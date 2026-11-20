#!/usr/bin/env python3
"""扫历史 run 的归因表，算"到底有没有在 fuzz"（Z1）。

判据：`execs / corpus` 是变异放大倍数。libFuzzer 初始化阶段会把每条语料跑一遍，
所以 ≈1.00 意味着整个 campaign 都在初始化、一次变异都没发生。

用法：
    python3 scripts/init_share.py ~/runs
    python3 scripts/init_share.py ~/runs --detail
"""
import os
import re
import sys

ROW = re.compile(
    r"^\|\s*(\S+)\s*\|\s*(\w+)\s*\|\s*(\d+)\s*\|\s*(\S+)\s*\|\s*(\S+)\s*\|\s*(\d+)\s*\|"
)


def parse_attribution(path):
    """返回 [(harness, state, execs, corpus)]，只含 Measured 槽。"""
    rows = []
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                m = ROW.match(line.strip())
                if not m:
                    continue
                hid, state, execs, _edges, _ft, corpus = m.groups()
                if state != "Measured":
                    continue
                rows.append((hid, state, int(execs), int(corpus)))
    except OSError:
        return []
    return rows


def round_dirs(base):
    out = []
    for name in os.listdir(base):
        if len(name) > 1 and name[0] == "r" and name[1:].isdigit():
            out.append((int(name[1:]), os.path.join(base, name)))
    return sorted(out)


def main():
    root = os.path.expanduser(sys.argv[1] if len(sys.argv) > 1 else "~/runs")
    detail = "--detail" in sys.argv
    print(f"{'run':22s} {'r':>2s} {'m':>3s} {'eff':>4s} {'execs':>12s} {'corpus':>8s} {'amp':>8s}")
    print("-" * 78)
    totals = {"runs": 0, "rounds": 0, "measured": 0, "effective": 0}
    worst = []
    for run in sorted(os.listdir(root)):
        base = os.path.join(root, run)
        if not os.path.isdir(base):
            continue
        totals["runs"] += 1
        for rnd, d in round_dirs(base):
            att = os.path.join(d, "attribution.md")
            if not os.path.isfile(att):
                continue
            rows = parse_attribution(att)
            if not rows:
                continue
            totals["rounds"] += 1
            totals["measured"] += len(rows)
            eff = [r for r in rows if r[3] > 0 and r[2] / r[3] >= 2.0]
            totals["effective"] += len(eff)
            execs = sum(r[2] for r in rows)
            corpus = sum(r[3] for r in rows)
            amp = execs / corpus if corpus else 0.0
            print(
                f"{run[:22]:22s} {rnd:>2d} {len(rows):>3d} {len(eff):>4d} "
                f"{execs:>12d} {corpus:>8d} {amp:>7.2f}x"
            )
            if len(eff) < len(rows):
                worst.append((run, rnd, len(rows) - len(eff), len(rows)))
            if detail:
                for hid, _st, ex, co in rows:
                    a = ex / co if co else 0.0
                    mark = "ZERO" if co and a < 2.0 else "    "
                    print(f"    {mark} {hid:>6s} execs={ex:>10d} corpus={co:>7d} amp={a:>7.2f}x")
    print("-" * 78)
    if totals["measured"]:
        pct = 100.0 * totals["effective"] / totals["measured"]
        print(
            f"合计：{totals['runs']} run / {totals['rounds']} 轮 / "
            f"{totals['measured']} 个 Measured 槽，其中 {totals['effective']} 个真的在 fuzz "
            f"（{pct:.1f}%）"
        )
    if worst:
        print("\n零变异最严重的轮次：")
        for run, rnd, zero, total in sorted(worst, key=lambda x: -x[2])[:10]:
            print(f"  {run} r{rnd}: {zero}/{total} 槽没有变异")


if __name__ == "__main__":
    main()
