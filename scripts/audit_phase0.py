#!/usr/bin/env python3
"""Phase 0 受控审计分析器（配套 faio-agents::audit 的 FAIO_AUDIT_GUIDANCE=1）。

只读 campaign 产物，不跑任何 LLM。输入是 `faio campaign --base <BASE>` 的目录。

它回答三个问题：

S1 真靶点翻绿率：Real 臂（agent 看过真靶点）vs Placebo 臂（真靶点被藏起来，
   换成已覆盖 API）。口径 = 该 slot 的 `real_sites` 在**下一轮**的覆盖并集里
   被覆盖的比例。两臂的 prompt / 预算 / 执行层相同，只差第 1 节内容。

S2 字面泄漏：本轮 guidance 的字符 5-gram 有多少原样出现在下一轮的 harness 源码里。
   > 30% 说明"引导"退化成"抄写"，无论翻绿率多高都不算有效引导。

S3 有效增益：Real 臂比 Placebo 臂多翻绿的站点数（每轮归一化到 slot 数），
   以及每新增一个覆盖站点的 token 成本。

用法：python3 scripts/audit_phase0.py ~/runs/audit-1
产物：<base>/audit/phase0.json、<base>/audit/phase0.md
"""

import glob
import json
import math
import os
import re
import sys
from collections import defaultdict

SITE_RE = re.compile(r"(.*):(\d+):(\d+)$")

# 单个 slot 最多计多少个位点：一个函数的 103 个 branch 会把整臂的率拽偏，
# 抽样后两臂的"位点数"量级接近，率才可比。抽样是确定性的（排序后等距取）。
MAX_SITES_PER_SLOT = 12


def sample_sites(sites, cap=MAX_SITES_PER_SLOT):
    sites = sorted(set(sites))
    if len(sites) <= cap:
        return sites
    step = len(sites) / cap
    return [sites[int(i * step)] for i in range(cap)]


def site_key(path, line, col):
    """把绝对/相对路径统一成 `src/...:line:col`（与 guidance 落盘口径一致）。"""
    i = path.rfind("/src/")
    if i >= 0:
        path = "src/" + path[i + 5:]
    return "%s:%s:%s" % (path, line, col)


def split_site(s):
    m = SITE_RE.match(s)
    if not m:
        return None
    return site_key(m.group(1), m.group(2), m.group(3))


def covered_in(fuzzer_dir):
    """单个 fuzzer 的已覆盖站点集合（count>0）。"""
    out = set()
    p = os.path.join(fuzzer_dir, "coverage", "profile.json")
    try:
        with open(p, errors="ignore") as f:
            d = json.load(f)
    except Exception:
        return out
    for b in d.get("branches") or []:
        if (b.get("count") or 0) <= 0:
            continue
        f_ = b.get("file", "")
        i = f_.rfind("/src/")
        if i >= 0:
            f_ = "src/" + f_[i + 5:]
        out.add(site_key(f_, b.get("line", 0), b.get("col", 0)))
    return out


def fuzzer_profiles(round_dir):
    out = {}
    for d in sorted(glob.glob(os.path.join(round_dir, "fuzzers", "*"))):
        name = os.path.basename(d)
        if name.startswith("fuzzer_"):
            out[name[len("fuzzer_"):]] = covered_in(d)
    return out


def load_audit(base, r_no, round_dir):
    """优先读 <base>/audit_sealed/rN.json（含真实靶点），否则读轮目录里的公开记录。"""
    sealed = os.path.join(base, "audit_sealed", "r%d.json" % r_no)
    if os.path.isfile(sealed):
        try:
            with open(sealed, errors="ignore") as f:
                return json.load(f), "sealed"
        except Exception:
            pass
    pub = os.path.join(round_dir, "state", "audit_guidance.json")
    if os.path.isfile(pub):
        try:
            with open(pub, errors="ignore") as f:
                return json.load(f), "public"
        except Exception:
            pass
    return None, None


def covered_sites(round_dir):
    """本轮所有 fuzzer 覆盖并集（profile.json 里 count>0 的分支站点）。"""
    out = set()
    for p in sorted(glob.glob(os.path.join(round_dir, "fuzzers", "*", "coverage", "profile.json"))):
        try:
            with open(p, errors="ignore") as f:
                d = json.load(f)
        except Exception:
            continue
        for b in d.get("branches") or []:
            if (b.get("count") or 0) <= 0:
                continue
            out.add(site_key(b.get("file", ""), b.get("line", 0), b.get("col", 0)))
    return out


def norm_text(s):
    return re.sub(r"\s+", " ", s)


def ngrams(text, n=5):
    t = norm_text(text)
    return {t[i:i + n] for i in range(max(0, len(t) - n + 1))}


def harness_text(round_dir):
    """下一轮所有 harness 源码拼起来（S2 泄漏 / S4 尝试率共用）。"""
    out = []
    for h in sorted(glob.glob(os.path.join(round_dir, "harnesses", "*.rs"))):
        try:
            out.append(open(h, errors="ignore").read())
        except Exception:
            pass
    return "\n".join(out)


def mentioned(text, key):
    """目标是否被下一轮 harness 真调用过（不是只出现在注释里也难分清，按弱信号计）。"""
    if not text:
        return False
    parts = [p for p in key.split("::") if p]
    if len(parts) >= 2:
        owner = parts[-2]
        method = parts[-1]
        if "%s::%s" % (owner, method) in text:
            return True
        if (".%s(" % method) in text or ("::%s(" % method) in text:
            return True
    return parts[-1] in text if parts else False


def round_tokens(round_dir):
    try:
        with open(os.path.join(round_dir, "round_report.md"), errors="ignore") as f:
            m = re.search(r"tokens_budget_used=(\d+)", f.read())
        return int(m.group(1)) if m else None
    except Exception:
        return None


def z_test(k1, n1, k2, n2):
    """两比例 z 检验（双侧），返回 (z, p)。样本不足返回 (None, None)。"""
    if n1 == 0 or n2 == 0:
        return None, None
    p1, p2 = k1 / n1, k2 / n2
    p = (k1 + k2) / (n1 + n2)
    se = math.sqrt(p * (1 - p) * (1 / n1 + 1 / n2)) if 0 < p < 1 else 0.0
    if se == 0:
        return None, None
    z = (p1 - p2) / se
    pv = math.erfc(abs(z) / math.sqrt(2))
    return z, pv


def main(base):
    rounds = []
    for d in glob.glob(os.path.join(base, "r*")):
        if not os.path.isdir(d):
            continue
        m = re.match(r"r(\d+)", os.path.basename(d))
        if m:
            rounds.append((int(m.group(1)), d))
    rounds.sort()
    if not rounds:
        print("没有 rN 轮次目录：%s" % base)
        return 1

    # ---------- S1 / S3：两臂的下一轮翻绿率 ----------
    per_round = []
    pooled = defaultdict(lambda: {"sites": 0, "hits": 0, "slots": 0})
    for idx in range(len(rounds) - 1):
        r_no, r_dir = rounds[idx]
        n_no, n_dir = rounds[idx + 1]
        audit, source = load_audit(base, r_no, r_dir)
        if audit is None:
            per_round.append({"round": r_no, "skipped": "no_audit_file"})
            continue
        if audit.get("mode") not in ("ab-parity", "ab-paired"):
            per_round.append({"round": r_no, "skipped": "mode=%s" % audit.get("mode")})
            continue
        cov_next = covered_sites(n_dir)
        htext_next = harness_text(n_dir)
        per_fuzzer = fuzzer_profiles(n_dir)
        union_next = set().union(*per_fuzzer.values()) if per_fuzzer else set()
        pre = set()
        for d in glob.glob(os.path.join(r_dir, "fuzzers", "*")):
            pre |= covered_in(d)
        inj_p = os.path.join(n_dir, "state", "guidance_injected.json")
        inj = {}
        if os.path.isfile(inj_p):
            try:
                with open(inj_p, errors="ignore") as f:
                    inj = json.load(f)
            except Exception:
                inj = {}
        hid_of = "harness_%s" % audit.get("harness_id")
        if not cov_next:
            # 下一轮还在跑（没有 profile）→ 这一对没有测量意义，跳过而不是记 0。
            per_round.append({"round": r_no, "skipped": "next_round_without_coverage"})
            continue
        row = {"round": r_no, "next": n_no, "arms": {}}
        for arm in ("real", "placebo"):
            slots = [s for s in audit.get("records", []) if s.get("arm") == arm]
            n_sites = hits = 0
            own_hits = other_hits = pre_hits = 0
            n_targets = attempted = 0
            slot_fracs = []
            for s in slots:
                sites = {x for x in (split_site(si) for si in s.get("real_sites", [])) if x}
                if not sites:
                    continue
                sites = sample_sites(sites)
                name = "%s_s%d_guidance.md" % (hid_of, s.get("slot", 0))
                hid = inj.get(name)
                own = per_fuzzer.get(hid, set()) if hid else set()
                h = sum(1 for si in sites if si in cov_next)
                n_sites += len(sites)
                hits += h
                own_hits += sum(1 for si in sites if si in own)
                other_hits += sum(1 for si in sites if si in union_next and si not in own)
                pre_hits += sum(1 for si in sites if si in pre)
                slot_fracs.append(h / len(sites))
                for key in s.get("real") or []:
                    n_targets += 1
                    if mentioned(htext_next, key):
                        attempted += 1
            row["arms"][arm] = {
                "slots": len(slots),
                "sites": n_sites,
                "hits": hits,
                "own_hits": own_hits,
                "other_hits": other_hits,
                "pre_hits": pre_hits,
                "rate": (hits / n_sites) if n_sites else None,
                "mean_slot_rate": (sum(slot_fracs) / len(slot_fracs)) if slot_fracs else None,
                "targets": n_targets,
                "attempted": attempted,
                "attempt_rate": (attempted / n_targets) if n_targets else None,
            }
            pooled[arm]["sites"] += n_sites
            pooled[arm]["hits"] += hits
            pooled[arm]["slots"] += len(slots)
        per_round.append(row)

    z, p = z_test(
        pooled["real"]["hits"], pooled["real"]["sites"],
        pooled["placebo"]["hits"], pooled["placebo"]["sites"],
    )

    # 有效样本 = 两臂都有 sites 的轮次
    scored = [r for r in per_round if "arms" in r and r["arms"]["real"]["sites"] and r["arms"]["placebo"]["sites"]]

    # ---------- S2：guidance 字面泄漏到下一轮 harness ----------
    leaks = []
    for idx in range(len(rounds) - 1):
        r_no, r_dir = rounds[idx]
        n_no, n_dir = rounds[idx + 1]
        gfiles = sorted(glob.glob(os.path.join(r_dir, "coverage_guidance", "*.md")))
        hs = sorted(glob.glob(os.path.join(n_dir, "harnesses", "*.rs")))
        if not gfiles or not hs:
            continue
        htext = ""
        for h in hs:
            try:
                htext += "\n" + open(h, errors="ignore").read()
            except Exception:
                pass
        hg = ngrams(htext)
        rates = []
        for g in gfiles:
            try:
                text = open(g, errors="ignore").read()
            except Exception:
                continue
            gs = ngrams(text)
            if not gs:
                continue
            rates.append(len(gs & hg) / len(gs))
        if rates:
            leaks.append({"round": r_no, "files": len(rates),
                          "mean_leak": sum(rates) / len(rates),
                          "max_leak": max(rates)})

    # ---------- 汇总 ----------
    toks = {r_no: round_tokens(d) for r_no, d in rounds}
    new_branches = None
    if scored:
        extra = sum(
            (r["arms"]["real"]["hits"] / max(1, r["arms"]["real"]["slots"]))
            - (r["arms"]["placebo"]["hits"] / max(1, r["arms"]["placebo"]["slots"]))
            for r in scored
        )
        # 这是每轮平均，不是求和（历史版本把求和标成"每轮平均"，差了一倍）。
        new_branches = extra / len(scored)

    total_tokens = sum(v for v in toks.values() if v)
    result = {
        "base": base,
        "rounds": [r_no for r_no, _ in rounds],
        "s1_s3": {
            "per_round": per_round,
            "pooled": dict(pooled),
            "z": z,
            "p_value": p,
            "delta_pp": (
                None if not scored else
                100.0 * (pooled["real"]["hits"] / pooled["real"]["sites"]
                         - pooled["placebo"]["hits"] / pooled["placebo"]["sites"])
            ),
            "extra_branches_per_round": new_branches,
        },
        "s2_leak": {
            "per_round": leaks,
            "mean": (sum(x["mean_leak"] for x in leaks) / len(leaks)) if leaks else None,
        },
        "tokens": {"per_round": toks, "total": total_tokens},
    }

    out_dir = os.path.join(base, "audit")
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "phase0.json"), "w") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)

    lines = ["# Phase 0 审计：guidance A/B（真靶点 vs 占位）", "",
             "- base: `%s`" % base,
             "- 轮次: %s" % ", ".join("r%d" % n for n, _ in rounds),
             "- 口径: slot 的 real_sites 在下一轮覆盖并集里被覆盖的比例；两臂 prompt/预算/执行层相同。",
             "- 位点抽样: 每个 slot 最多计 %d 个位点（排序后等距），避免单个大函数把整臂的率拽偏。" % MAX_SITES_PER_SLOT,
             "- 归因: 只有 `本槽`（该 guidance 被注入到的那个 fuzzer）的覆盖能归因给引导；"
             "并集里的其它覆盖是跨槽污染，单独列出。", ""]

    lines += ["| 轮 | Real 槽 | Real 翻绿 | Real 本槽 | Placebo 槽 | Placebo 翻绿 | Placebo 本槽 | 差值 |",
              "|---|---|---|---|---|---|---|---|"]
    for r in per_round:
        if "skipped" in r:
            lines.append("| r%d | - | - | - | - | 跳过：%s |" % (r["round"], r["skipped"]))
            continue
        a, b = r["arms"]["real"], r["arms"]["placebo"]
        fmt = lambda x: "-" if x["rate"] is None else "%.1f%% (%d/%d)" % (100 * x["rate"], x["hits"], x["sites"])
        own = lambda x: "%d/%d" % (x.get("own_hits", 0), x["sites"])
        d = "-"
        if a["rate"] is not None and b["rate"] is not None:
            d = "%+.1f pp" % (100 * (a["rate"] - b["rate"]))
        lines.append("| r%d→r%d | %d | %s | %s | %d | %s | %s | %s |" % (
            r["round"], r["next"], a["slots"], fmt(a), own(a), b["slots"], fmt(b), own(b), d))
    lines.append("")
    pr, pb = pooled["real"], pooled["placebo"]
    lines.append("- 合计 Real: **%d/%d**；Placebo: **%d/%d**" % (pr["hits"], pr["sites"], pb["hits"], pb["sites"]))
    if z is not None:
        lines.append("- 两比例 z=%.2f，p=%.4f（双侧，正态近似）" % (z, p))
    else:
        lines.append("- 两比例检验：样本不足，未计算")
    if new_branches is not None:
        lines.append("- 有效增益：每轮平均 **%+.2f** 个额外翻绿站点（Real − Placebo，按 slot 归一）" % new_branches)

    lines += ["", "## S4 下一轮 harness 是否提到目标（尝试率）", "",
              "| 轮 | Real 目标 | Real 提到 | Placebo(hidden) 目标 | Placebo 提到 |",
              "|---|---|---|---|---|"]
    for r in per_round:
        if "skipped" in r or "arms" not in r:
            continue
        a, b = r["arms"]["real"], r["arms"]["placebo"]
        fmt = lambda x: "-" if x["attempt_rate"] is None else "%.1f%% (%d/%d)" % (
            100 * x["attempt_rate"], x["attempted"], x["targets"])
        lines.append("| r%d→r%d | %d | %s | %d | %s |" % (
            r["round"], r["next"], a["targets"], fmt(a), b["targets"], fmt(b)))
    lines += ["", "## S2 字面泄漏（guidance 5-gram 出现在下一轮 harness）", "",
              "| 轮 | 文件数 | 平均泄漏 | 最大泄漏 |", "|---|---|---|---|"]
    for x in leaks:
        lines.append("| r%d | %d | %.1f%% | %.1f%% |" % (x["round"], x["files"], 100 * x["mean_leak"], 100 * x["max_leak"]))
    if leaks:
        mean = sum(x["mean_leak"] for x in leaks) / len(leaks)
        lines.append("")
        lines.append("- 总体平均：**%.1f%%**（阈值 30%%，超过即判引导退化为抄写）" % (100 * mean))

    lines += ["", "## 成本", ""]
    for r_no, d in rounds:
        if toks.get(r_no):
            lines.append("- r%d: %s tokens" % (r_no, format(toks[r_no], ",")))
    lines.append("- 合计：%s tokens" % format(total_tokens, ","))

    with open(os.path.join(out_dir, "phase0.md"), "w") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(os.path.expanduser(sys.argv[1])))
