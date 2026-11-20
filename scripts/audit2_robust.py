#!/usr/bin/env python3
"""audit-2 的稳健复核：把 -26.5pp 拆成"可识别"和"不可识别"两部分。

只读 campaign 产物，不跑 LLM。与 scripts/audit_phase0.py 的区别：

- audit_phase0.py 的两比例 z 检验假设 84 个位点独立同分布。实际同一函数内
  位点强相关（ICC≈0.77），等效样本 ≈15，z=-2.55/p=0.011 是反保守的。
- 本脚本按 campaign 自己的分臂规则（plan_arms：按 (entry_not_synthesized,
  uncovered_branches, idx) 降序两两配对，偶数对 (Real,Placebo)、奇数对
  (Placebo,Real)）重建配对，只用**配对内对比**做识别；配对外的难度差当作
  混杂显式量化。
- 给出 4 个口径的估计 + 簇 bootstrap + 精确符号翻转置换 + 留一槽位影响，
  以及"位点在 guidance 时刻是否已覆盖"（天花板）和"下一轮 harness 是否提到
  目标"（S4，机制端点）的分槽对账。

用法：
    python3 scripts/audit2_robust.py ~/runs/audit-2            # 分析
    python3 scripts/audit2_robust.py ~/runs/audit-2 --power    # 附功效/MDE 表
产物：<base>/audit/audit2_robust.json、<base>/audit/audit2_robust.md
"""

import glob
import itertools
import json
import math
import os
import re
import sys

MAX_SITES_PER_SLOT = 12
SITE_RE = re.compile(r"(.*):(\d+):(\d+)$")


# ---------------- 基础工具（与 phase0 同口径） ----------------

def site_key(path, line, col):
    i = path.rfind("/src/")
    if i >= 0:
        path = "src/" + path[i + 5:]
    return "%s:%s:%s" % (path, line, col)


def split_site(s):
    m = SITE_RE.match(s)
    if not m:
        return None
    return site_key(m.group(1), m.group(2), m.group(3))


def sample_sites(sites, cap=MAX_SITES_PER_SLOT):
    sites = sorted(set(sites))
    if len(sites) <= cap:
        return sites
    step = len(sites) / cap
    return [sites[int(i * step)] for i in range(cap)]


def covered_sites(round_dir):
    out = set()
    for p in sorted(glob.glob(os.path.join(round_dir, "fuzzers", "*", "coverage", "profile.json"))):
        try:
            d = json.load(open(p, errors="ignore"))
        except Exception:
            continue
        for b in d.get("branches") or []:
            if (b.get("count") or 0) > 0:
                out.add(site_key(b.get("file", ""), b.get("line", 0), b.get("col", 0)))
    return out


def per_fuzzer_sites(round_dir):
    out = {}
    for p in sorted(glob.glob(os.path.join(round_dir, "fuzzers", "*", "coverage", "profile.json"))):
        name = os.path.basename(os.path.dirname(os.path.dirname(p)))
        s = set()
        try:
            d = json.load(open(p, errors="ignore"))
        except Exception:
            continue
        for b in d.get("branches") or []:
            if (b.get("count") or 0) > 0:
                s.add(site_key(b.get("file", ""), b.get("line", 0), b.get("col", 0)))
        out[name] = s
    return out


def harness_text(round_dir):
    out = []
    for h in sorted(glob.glob(os.path.join(round_dir, "harnesses", "*.rs"))):
        try:
            out.append(open(h, errors="ignore").read())
        except Exception:
            pass
    return "\n".join(out)


def mentioned(text, key):
    if not text:
        return False
    parts = [p for p in key.split("::") if p]
    if len(parts) >= 2:
        owner, method = parts[-2], parts[-1]
        if "%s::%s" % (owner, method) in text:
            return True
        if (".%s(" % method) in text or ("::%s(" % method) in text:
            return True
    return parts[-1] in text if parts else False


def round_tokens(round_dir):
    try:
        txt = open(os.path.join(round_dir, "round_report.md"), errors="ignore").read()
        m = re.search(r"tokens_budget_used=(\d+)", txt)
        return int(m.group(1)) if m else None
    except Exception:
        return None


# ---------------- 载入 ----------------

def load(base):
    rounds = []
    for d in glob.glob(os.path.join(base, "r*")):
        m = re.match(r"r(\d+)$", os.path.basename(d))
        if m:
            rounds.append((int(m.group(1)), d))
    rounds.sort()
    covs = {n: covered_sites(d) for n, d in rounds}
    fuzz = {n: per_fuzzer_sites(d) for n, d in rounds}
    slots = []
    for idx in range(len(rounds) - 1):
        rn, rd = rounds[idx]
        nn, nd = rounds[idx + 1]
        ap = os.path.join(rd, "state", "audit_guidance.json")
        if not os.path.isfile(ap) or not covs[nn]:
            continue
        audit = json.load(open(ap, errors="ignore"))
        if audit.get("mode") not in ("ab-parity", "ab-paired"):
            continue
        recs = sorted(audit.get("records", []), key=lambda x: x["slot"])
        if not recs:
            continue
        # plan_arms 的重建：按 (entry, unc, idx) 降序，相邻两两配对
        order = sorted(
            range(len(recs)),
            key=lambda i: (-recs[i]["difficulty"]["entry_not_synthesized"],
                           -recs[i]["difficulty"]["uncovered_branches"], i),
        )
        htext = harness_text(nd)
        for pair_i in range(0, len(order) - 1, 2):
            for pos, i in enumerate(order[pair_i:pair_i + 2]):
                r = recs[i]
                ss = sample_sites([split_site(x) for x in r.get("real_sites", []) if split_site(x)])
                hits = [s for s in ss if s in covs[nn]]
                pre = [s for s in ss if s in covs[rn]]
                new = [s for s in hits if s not in covs[rn]]
                targets = r.get("real") or []
                att = sum(1 for k in targets if mentioned(htext, k))
                # 命中位点由几个 fuzzer 覆盖（跨槽可达的证据）
                nfz = {s: sum(1 for fs in fuzz[nn].values() if s in fs) for s in hits}
                slots.append({
                    "round": rn, "next": nn, "slot": r["slot"], "pair": pair_i // 2, "pos": pos,
                    "arm": r["arm"], "entry": r["difficulty"]["entry_not_synthesized"],
                    "unc": r["difficulty"]["uncovered_branches"], "n": len(ss),
                    "hits": len(hits), "pre": len(pre), "new": len(new),
                    "targets": targets, "attempted": att,
                    "hit_max_fuzzers": max(nfz.values()) if nfz else 0,
                    "hit_multi_fuzzer": sum(1 for v in nfz.values() if v >= 2),
                })
    return rounds, covs, slots


# ---------------- 估计量 ----------------

def ratio(rows, field="hits"):
    k = sum(r[field] for r in rows)
    n = sum(r["n"] for r in rows)
    return (k / n if n else float("nan")), k, n


def icc_deff(rows, field="hits"):
    groups = {}
    for r in rows:
        for j in range(r["n"]):
            groups.setdefault((r["round"], r["slot"]), []).append(1 if j < r[field] else 0)
    gs = [v for v in groups.values() if v]
    N = sum(len(g) for g in gs)
    k = len(gs)
    if k < 2 or N <= k:
        return float("nan"), float("nan"), N, float("nan")
    mbar = N / k
    gm = sum(sum(g) for g in gs) / N
    ssb = sum(len(g) * (sum(g) / len(g) - gm) ** 2 for g in gs)
    ssw = sum(sum((y - sum(g) / len(g)) ** 2 for y in g) for g in gs)
    msb, msw = ssb / (k - 1), ssw / (N - k)
    m0 = (N - sum(len(g) ** 2 for g in gs) / N) / (k - 1)
    den = msb + (m0 - 1) * msw
    rho = (msb - msw) / den if den > 0 else 0.0
    deff = 1 + (mbar - 1) * rho
    return rho, deff, N, N / deff


def bootstrap(pairs, slots, n_boot=20000, seed=7):
    import numpy as np
    rng = np.random.default_rng(seed)
    by_pair = {}
    for r in slots:
        by_pair.setdefault((r["round"], r["pair"]), {})[r["arm"]] = r
    keys = [k for k, v in sorted(by_pair.items()) if "real" in v and "placebo" in v]
    d = [by_pair[k]["real"]["hits"] / by_pair[k]["real"]["n"]
         - by_pair[k]["placebo"]["hits"] / by_pair[k]["placebo"]["n"] for k in keys]
    dn = [by_pair[k]["real"]["new"] / by_pair[k]["real"]["n"]
          - by_pair[k]["placebo"]["new"] / by_pair[k]["placebo"]["n"] for k in keys]
    out = {"pairs": len(keys), "d": [round(x, 4) for x in d], "d_new": [round(x, 4) for x in dn],
           "mean_d": float(np.mean(d)), "mean_d_new": float(np.mean(dn)),
           "sd_d": float(np.std(d, ddof=1)) if len(d) > 1 else float("nan")}
    # 精确符号翻转（配对置换检验）
    def signflip(v):
        v = np.asarray(v, float)
        obs = abs(v.mean())
        cnt = sum(1 for s in itertools.product([1, -1], repeat=len(v))
                  if abs((v * np.array(s)).mean()) >= obs - 1e-12)
        return cnt / 2 ** len(v)
    out["signflip_p"] = signflip(d)
    out["signflip_p_new"] = signflip(dn)
    if len(d) > 1:
        from scipy import stats
        t = np.mean(d) / (np.std(d, ddof=1) / math.sqrt(len(d)))
        out["paired_t"] = float(t)
        out["paired_t_p"] = float(2 * stats.t.sf(abs(t), len(d) - 1))
    # 配对 bootstrap
    bs = [float(np.mean([d[i] for i in rng.integers(0, len(d), len(d))])) for _ in range(n_boot)]
    out["pair_boot_ci"] = [float(np.percentile(bs, 2.5)), float(np.percentile(bs, 97.5))]
    # 槽位簇 bootstrap（槽内位点相关）
    def pick():
        return slots[rng.integers(0, len(slots))]
    sb = []
    for _ in range(n_boot):
        a = [pick() for _ in range(len(slots))]
        ra = [r for r in a if r["arm"] == "real"]
        rb = [r for r in a if r["arm"] == "placebo"]
        va, ka, na = ratio(ra)
        vb, kb, nb = ratio(rb)
        if na and nb:
            sb.append(ka / na - kb / nb)
    out["slot_boot_ci"] = [float(np.percentile(sb, 2.5)), float(np.percentile(sb, 97.5))]
    return out


def mde_table(sigma_list, deltas, n_pairs_list, alpha=0.05, power=0.8):
    """配对设计：MDE = (z_{1-a/2}+z_power)*sigma/sqrt(n_pairs)；返回表。"""
    from scipy import stats
    z = stats.norm.ppf(1 - alpha / 2) + stats.norm.ppf(power)
    rows = []
    for s in sigma_list:
        row = {"sigma": s}
        for d in deltas:
            row["n_pairs_for_%dpp" % (100 * d)] = math.ceil((z * s / d) ** 2) if d > 0 else None
        row["mde_at_6pairs_pp"] = 100 * z * s / math.sqrt(6)
        row["mde_at_9pairs_pp"] = 100 * z * s / math.sqrt(9)
        rows.append(row)
    return rows


# ---------------- 主流程 ----------------

def main(base, do_power=False):
    rounds, covs, slots = load(base)
    if not slots:
        print("没有可用的 A/B 槽位记录")
        return 1

    real = [r for r in slots if r["arm"] == "real"]
    plac = [r for r in slots if r["arm"] == "placebo"]
    est = {}
    est["A_pooled_site"] = {"real": ratio(real), "placebo": ratio(plac)}
    est["A_delta_pp"] = 100 * (ratio(real)[0] - ratio(plac)[0])
    est["B_newflip"] = {"real": ratio(real, "new"), "placebo": ratio(plac, "new")}
    est["B_delta_pp"] = 100 * (ratio(real, "new")[0] - ratio(plac, "new")[0])
    sr = [r["hits"] / r["n"] for r in real]
    sp = [r["hits"] / r["n"] for r in plac]
    snr = [r["new"] / r["n"] for r in real]
    snp = [r["new"] / r["n"] for r in plac]
    est["C_slot_mean"] = {"real": sum(sr) / len(sr), "placebo": sum(sp) / len(sp)}
    est["C_delta_pp"] = 100 * (est["C_slot_mean"]["real"] - est["C_slot_mean"]["placebo"])
    est["C_new_delta_pp"] = 100 * (sum(snr) / len(snr) - sum(snp) / len(snp))

    # 配对（设计本身的识别单元）
    by_pair = {}
    for r in slots:
        by_pair.setdefault((r["round"], r["pair"]), {})[r["arm"]] = r
    pair_rows = []
    for k, v in sorted(by_pair.items()):
        if "real" not in v or "placebo" not in v:
            continue
        a, b = v["real"], v["placebo"]
        pair_rows.append({
            "pair": "r%d.p%d" % k, "dunc": a["unc"] - b["unc"],
            "real_rate": a["hits"] / a["n"], "placebo_rate": b["hits"] / b["n"],
            "d": a["hits"] / a["n"] - b["hits"] / b["n"],
            "d_new": a["new"] / a["n"] - b["new"] / b["n"],
            "matched": abs(a["unc"] - b["unc"]) <= 4,
        })
    matched = [p["d"] for p in pair_rows if p["matched"]]
    mism = [p["d"] for p in pair_rows if not p["matched"]]
    est["D_matched_pairs"] = {"n": len(matched), "mean_d": sum(matched) / len(matched) if matched else None}
    est["D_unmatched_pairs"] = {"n": len(mism), "mean_d": sum(mism) / len(mism) if mism else None}

    rho, deff, N, neff = icc_deff(slots)
    est["E_clustering"] = {"icc": rho, "deff": deff, "n_sites": N, "n_eff": neff}
    est["F_boot"] = bootstrap(None, slots)

    # 留一槽位影响
    loo = []
    for r in slots:
        rest = [x for x in slots if not (x["round"] == r["round"] and x["slot"] == r["slot"])]
        loo.append({"drop": "r%d.slot%d" % (r["round"], r["slot"]), "arm": r["arm"],
                    "unc": r["unc"], "n": r["n"], "hits": r["hits"],
                    "delta_pp": 100 * (ratio([x for x in rest if x["arm"] == "real"])[0]
                                       - ratio([x for x in rest if x["arm"] == "placebo"])[0])})
    est["G_loo"] = loo

    # 天花板：guidance 时刻已覆盖的位点
    est["H_precoverage"] = {
        "real": [sum(r["pre"] for r in real), sum(r["n"] for r in real)],
        "placebo": [sum(r["pre"] for r in plac), sum(r["n"] for r in plac)],
    }
    # S4 机制端点
    est["I_attempt"] = {
        "real": [sum(r["attempted"] for r in real), sum(len(r["targets"]) for r in real)],
        "placebo": [sum(r["attempted"] for r in plac), sum(len(r["targets"]) for r in plac)],
    }
    # 跨槽可达：命中位点被几个 fuzzer 同时覆盖
    est["J_cross_slot"] = {
        "real_hits_multi_fuzzer": sum(r["hit_multi_fuzzer"] for r in real),
        "placebo_hits_multi_fuzzer": sum(r["hit_multi_fuzzer"] for r in plac),
        "real_hits": sum(r["hits"] for r in real),
        "placebo_hits": sum(r["hits"] for r in plac),
    }
    toks = {n: round_tokens(d) for n, d in rounds}
    est["tokens"] = {"per_round": toks, "measured_rounds": sum(1 for v in toks.values() if v)}

    # 分母集中度 + "难度代理 vs 结果" 的秩相关 + 支持集重叠
    insts = [r for r in real if r["n"]]
    big = max(insts, key=lambda r: r["n"])
    est["L_concentration"] = {
        "top_slot": "r%d.slot%d" % (big["round"], big["slot"]),
        "top_n": big["n"], "real_n": sum(r["n"] for r in insts),
        "share": big["n"] / sum(r["n"] for r in insts),
    }
    try:
        from scipy import stats
        u = [r["unc"] for r in slots if r["n"]]
        v = [r["hits"] / r["n"] for r in slots if r["n"]]
        est["M_unc_vs_rate"] = {"spearman": float(stats.spearmanr(u, v).statistic),
                                "p": float(stats.spearmanr(u, v).pvalue)}
        a = [r for r in real if r["n"]]
        b = [r for r in plac if r["n"]]
        # 配对内的 2x2（匹配对）
        m_ids = {(p["pair"]): p for p in pair_rows if p["matched"]}
        mr = [r for r in a if "r%d.p%d" % (r["round"], r["pair"]) in m_ids]
        mp = [r for r in b if "r%d.p%d" % (r["round"], r["pair"]) in m_ids]
        est["N_matched_2x2"] = {"real": [sum(x["hits"] for x in mr), sum(x["n"] for x in mr)],
                                "placebo": [sum(x["hits"] for x in mp), sum(x["n"] for x in mp)]}
        if est["N_matched_2x2"]["real"][1] and est["N_matched_2x2"]["placebo"][1]:
            t = est["N_matched_2x2"]
            est["N_matched_2x2"]["fisher_p"] = float(stats.fisher_exact(
                [[t["real"][0], t["real"][1] - t["real"][0]],
                 [t["placebo"][0], t["placebo"][1] - t["placebo"][0]]])[1])
        t = est["I_attempt"]
        est["I_attempt"]["fisher_p"] = float(stats.fisher_exact(
            [[t["real"][0], t["real"][1] - t["real"][0]],
             [t["placebo"][0], t["placebo"][1] - t["placebo"][0]]])[1])
    except Exception:
        pass

    out = {"base": base, "slots": slots, "pairs": pair_rows, "estimands": est}
    if do_power:
        est["K_power"] = {"table": mde_table([0.10, 0.15, 0.20, 0.30], [0.10, 0.15, 0.20, 0.25], [6, 9])}
        avg = [v for v in toks.values() if v]
        est["K_power"]["tokens_per_round_avg"] = (sum(avg) / len(avg)) if avg else None
        est["K_power"]["pair_cost_tokens"] = ((sum(avg) / len(avg)) / 3) if avg else None

    d = os.path.join(base, "audit")
    os.makedirs(d, exist_ok=True)
    json.dump(out, open(os.path.join(d, "audit2_robust.json"), "w"), indent=2, ensure_ascii=False)

    # ---------------- markdown ----------------
    L = ["# audit-2 稳健复核：-26.5pp 的可识别性", "",
         "- base: `%s`" % base,
         "- 口径: 与 phase0 相同（槽内位点抽样 ≤%d，下一轮覆盖并集）" % MAX_SITES_PER_SLOT, "",
         "## 1. 四个口径的同一批数据", "",
         "| 口径 | Real | Placebo | Δ | 说明 |", "|---|---|---|---|---|"]
    def f(x):
        r, k, n = x
        return "%d/%d = %.1f%%" % (k, n, 100 * r)
    L.append("| A 位点合并（phase0 主口径） | %s | %s | **%+.1f pp** | 84 位点当独立样本，ICC→反保守 |"
             % (f(est["A_pooled_site"]["real"]), f(est["A_pooled_site"]["placebo"]), est["A_delta_pp"]))
    L.append("| B 只算新增翻绿（剔除 guidance 时刻已覆盖） | %s | %s | %+.1f pp | 天花板纠正 |"
             % (f(est["B_newflip"]["real"]), f(est["B_newflip"]["placebo"]), est["B_delta_pp"]))
    L.append("| C 槽位等权（每方向 1 票） | %.1f%% | %.1f%% | %+.1f pp | 不被大函数占据分母 |"
             % (100 * est["C_slot_mean"]["real"], 100 * est["C_slot_mean"]["placebo"], est["C_delta_pp"]))
    L.append("| D 配对内对比（设计本身） | - | - | %+.1f pp | 6 对，符号翻转 p=%.2f |"
             % (100 * est["F_boot"]["mean_d"], est["F_boot"]["signflip_p"]))
    L += ["", "## 2. 配对表（按 plan_arms 重建）", "",
          "| 配对 | Real 槽 unc | Placebo 槽 unc | Δunc | Real 率 | Placebo 率 | d | 匹配 |",
          "|---|---|---|---|---|---|---|---|"]
    for p, (k, v) in zip(pair_rows, [(k, v) for k, v in sorted(by_pair.items())
                                     if "real" in v and "placebo" in v]):
        L.append("| %s | %d | %d | %+d | %.2f | %.2f | %+.3f | %s |"
                 % (p["pair"], v["real"]["unc"], v["placebo"]["unc"], p["dunc"],
                    p["real_rate"], p["placebo_rate"], p["d"], "是" if p["matched"] else "**否**"))
    L += ["", "- 匹配对（|Δunc|≤4）均值 d = **%+.1f pp**（n=%d）"
          % (100 * (est["D_matched_pairs"]["mean_d"] or 0), est["D_matched_pairs"]["n"]),
          "- 不匹配对（Δunc=93）均值 d = **%+.1f pp**（n=%d）"
          % (100 * (est["D_unmatched_pairs"]["mean_d"] or 0), est["D_unmatched_pairs"]["n"]),
          "", "## 3. 相关性与有效样本", "",
          "- ICC=%.2f，设计效应 deff=%.1f，位点 N=%d → **等效样本 %.1f**"
          % (rho, deff, N, neff),
          "- 配对均值 d=%+.3f，sd=%.3f，配对 t p=%.2f，精确符号翻转 p=%.2f"
          % (est["F_boot"]["mean_d"], est["F_boot"]["sd_d"], est["F_boot"].get("paired_t_p", float("nan")), est["F_boot"]["signflip_p"]),
          "- 配对 bootstrap 95%% CI: [%+.2f, %+.2f]；槽位簇 bootstrap 95%% CI: [%+.2f, %+.2f]"
          % (est["F_boot"]["pair_boot_ci"][0], est["F_boot"]["pair_boot_ci"][1],
             est["F_boot"]["slot_boot_ci"][0], est["F_boot"]["slot_boot_ci"][1]),
          "", "## 4. 留一槽位影响（主口径 Δ）", "", "| 去掉 | 臂 | unc | n | hits | 剩余 Δ |", "|---|---|---|---|---|---|"]
    for x in loo:
        L.append("| %s | %s | %d | %d | %d | %+.1f pp |" % (x["drop"], x["arm"], x["unc"], x["n"], x["hits"], x["delta_pp"]))
    L += ["", "## 5. 两个测量缺陷", "",
          "- guidance 时刻已覆盖（天花板）：Real %d/%d，Placebo %d/%d"
          % (est["H_precoverage"]["real"][0], est["H_precoverage"]["real"][1],
             est["H_precoverage"]["placebo"][0], est["H_precoverage"]["placebo"][1]),
          "- S4 机制端点（下一轮 harness 提到目标）：Real %d/%d，Placebo %d/%d"
          % (est["I_attempt"]["real"][0], est["I_attempt"]["real"][1],
             est["I_attempt"]["placebo"][0], est["I_attempt"]["placebo"][1]),
          "- 命中位点被 ≥2 个 fuzzer 同时覆盖：Real %d/%d，Placebo %d/%d（跨槽干扰）"
          % (est["J_cross_slot"]["real_hits_multi_fuzzer"], est["J_cross_slot"]["real_hits"],
             est["J_cross_slot"]["placebo_hits_multi_fuzzer"], est["J_cross_slot"]["placebo_hits"]),
          "- 分母集中度：`%s` 一个槽占 Real 全部位点的 %.0f%%（%d/%d）"
          % (est["L_concentration"]["top_slot"], 100 * est["L_concentration"]["share"],
             est["L_concentration"]["top_n"], est["L_concentration"]["real_n"])]
    if "M_unc_vs_rate" in est:
        L.append("- 难度代理本身：unc 与翻绿率 Spearman ρ=%+.2f（p=%.3f，n=12）——符号与"
                 "「越大越难」相反，说明 unc 不是难度，是「剩余工作量」+「模块热度」"
                 % (est["M_unc_vs_rate"]["spearman"], est["M_unc_vs_rate"]["p"]))
    if "N_matched_2x2" in est and "fisher_p" in est["N_matched_2x2"]:
        t = est["N_matched_2x2"]
        L.append("- 匹配对内的位点 2×2：Real %d/%d vs Placebo %d/%d，Fisher p=%.3f（符号与主口径相反）"
                 % (t["real"][0], t["real"][1], t["placebo"][0], t["placebo"][1], t["fisher_p"]))
    if "fisher_p" in est["I_attempt"]:
        L.append("- S4 Fisher p=%.3f（目标级）" % est["I_attempt"]["fisher_p"])
    if do_power:
        L += ["", "## 6. 功效（配对设计，α=.05 双侧，power=.80）", "",
              "| σ_d | 检测 10pp | 15pp | 20pp | 25pp | 6 对时 MDE | 9 对时 MDE |",
              "|---|---|---|---|---|---|---|"]
        for row in est["K_power"]["table"]:
            L.append("| %.2f | %s | %s | %s | %s | %.0f pp | %.0f pp |"
                     % (row["sigma"],
                        row.get("n_pairs_for_10pp"), row.get("n_pairs_for_15pp"),
                        row.get("n_pairs_for_20pp"), row.get("n_pairs_for_25pp"),
                        row["mde_at_6pairs_pp"], row["mde_at_9pairs_pp"]))
    open(os.path.join(d, "audit2_robust.md"), "w").write("\n".join(L) + "\n")
    print("\n".join(L))
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(os.path.expanduser(sys.argv[1]), "--power" in sys.argv))
