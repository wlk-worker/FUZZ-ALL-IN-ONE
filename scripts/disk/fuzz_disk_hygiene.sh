#!/usr/bin/env bash
# fuzz_disk_hygiene.sh — WSL 侧磁盘卫生 / 预算执行器
#
#   ./fuzz_disk_hygiene.sh --audit                 # 只报告，不写不删
#   ./fuzz_disk_hygiene.sh --admit                 # 开轮准入（四条件），失败 exit 1
#   ./fuzz_disk_hygiene.sh --prune [--apply]       # 轮末清理（默认 dry-run）
#   ./fuzz_disk_hygiene.sh --watch                 # 轮内看门狗，按阶梯输出降级指令
#
# 设计约束：
#  * 宿主空间只能从宿主读（guest 的 df 永远显示有空间）。
#  * 量不到宿主空间 = 准入失败（fail-closed），绝不默认放行。
#  * --prune 只在 $BASE 与 /dev/shm/prof 内删，且只删白名单模式。
set -u

BASE="${FAIO_RUNS_BASE:-/home/wlk/runs}"
HOST_VOL="${FAIO_HOST_VOL:-D:}"
BUDGET_GIB="${FAIO_ROUND_BUDGET_GIB:-6}"      # 每轮稳态预算
HARD_GIB="${FAIO_ROUND_HARD_GIB:-12}"         # 硬顶
HOST_RESERVE_GIB="${FAIO_HOST_RESERVE_GIB:-60}"
GUEST_MAX_GB="${FAIO_GUEST_MAX_GB:-60}"
PROF_TMP="${FAIO_PROF_TMP:-/dev/shm/prof}"
LOG_KEEP_MIB="${FAIO_LOG_KEEP_MIB:-2}"
TMP_DIRS="${FAIO_TMP_DIRS:-/tmp /var/tmp}"   # 回放残留常驻区，不在 runs/ 视野内
MODE=''; APPLY=0

while [ $# -gt 0 ]; do
  case "$1" in
    --audit) MODE=audit ;;
    --admit) MODE=admit ;;
    --prune) MODE=prune ;;
    --watch) MODE=watch ;;
    --apply) APPLY=1 ;;
    -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
  shift
done
[ -z "$MODE" ] && { echo "usage: $0 --audit|--admit|--prune|--watch [--apply]" >&2; exit 2; }

# ---------- helpers ----------
say()  { printf '%s\n' "$*"; }
note() { printf '  %s\n' "$*"; }
die()  { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

host_free_gib() {   # 打印宿主卷剩余 GiB；失败打印 UNKNOWN
  local ps="/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
  [ -x "$ps" ] || ps="$(command -v powershell.exe 2>/dev/null || true)"
  [ -n "$ps" ] || { echo UNKNOWN; return; }
  local bytes
  bytes=$("$ps" -NoProfile -NonInteractive -Command \
      "(Get-CimInstance Win32_LogicalDisk -Filter \"DeviceID='${HOST_VOL}'\").FreeSpace" \
      2>/dev/null | tr -d '\r\n ' ) || true
  case "$bytes" in ''|*[!0-9]*) echo UNKNOWN ;; *) awk -v b="$bytes" 'BEGIN{printf "%.1f", b/1073741824}' ;; esac
}

guest_used_gib() { df -B1 / | awk 'NR==2{printf "%.1f", $3/1073741824}'; }
guest_free_gib() { df -B1 / | awk 'NR==2{printf "%.1f", $4/1073741824}'; }
inode_use_pct()  { df -i / | awk 'NR==2{gsub("%","",$5); print $5}'; }

dir_gib() { [ -e "$1" ] || { echo 0; return; }; du -sxB1 "$1" 2>/dev/null | awk '{printf "%.2f", $1/1073741824}'; }

profraw_count() { find "$BASE" -xdev -type f -name '*.profraw' 2>/dev/null | wc -l; }

# 单轮目录用量：跑批目录里最新的 rN
latest_round_dir() {
  find "$BASE" -xdev -mindepth 2 -maxdepth 2 -type d -name 'r[0-9]*' -printf '%T@\t%p\n' 2>/dev/null \
    | sort -rn | head -1 | cut -f2-
}

# ---------- audit ----------
do_audit() {
  local hf gu gf ino pn rd
  hf=$(host_free_gib); gu=$(guest_used_gib); gf=$(guest_free_gib); ino=$(inode_use_pct)
  rd=$(latest_round_dir); pn=$(profraw_count)
  say "=== 预算审计 $(date -Is) ==="
  note "宿主 ${HOST_VOL}   剩余        : ${hf} GiB   (预留 ${HOST_RESERVE_GIB} GiB)"
  note "guest /          used/free  : ${gu} / ${gf} GiB  (上限 ${GUEST_MAX_GB} GB)"
  note "guest /          inode      : ${ino}%           (上限 80%)"
  note "本轮目录                    : ${rd:-<none>} = $(dir_gib "${rd:-/nonexistent}") GiB (预算 ${BUDGET_GIB} GiB)"
  note "遗留 profraw 文件数         : ${pn} 个         (必须为 0)"
  say "--- /tmp 类目录（runs/ 视野之外）---"
  for t in $TMP_DIRS; do
    [ -d "$t" ] || continue
    local ts; ts=$(timeout 20 du -sxB1 "$t" 2>/dev/null | awk '{printf "%.2f", $1/1073741824}')
    local tc; tc=$(timeout 20 find "$t" -xdev -type f -name '*.profraw*' 2>/dev/null | wc -l)
    note "$(printf '%-10s %8s GiB  profraw=%s' "$t" "${ts:-TIMEOUT(>20s)}" "$tc")"
  done
  say "--- 分类占用（本轮目录）---"
  if [ -n "$rd" ]; then
    for d in corpus corpus_shared seeds logs transcripts crash_reports coverage fuzzers; do
      local p="$rd/$d"; [ -e "$p" ] || p="$(dirname "$rd")/$d"; [ -e "$p" ] || continue
      note "$(printf '%-16s %8s GiB  %s' "$d" "$(dir_gib "$p")" "$p")"
    done
  fi
  say "--- 全盘 top10（>64 MiB）---"
  find "$BASE" -xdev -type f -size +64M -printf '%s\t%p\n' 2>/dev/null \
    | sort -rn | head -10 | awk -F'\t' '{printf "  %8.1f MiB  %s\n", $1/1048576, $2}'
  say "--- 超预算最多的目录 ---"
  find "$BASE" -xdev -mindepth 3 -maxdepth 3 -type d 2>/dev/null \
    | while read -r d; do s=$(du -sxB1 "$d" 2>/dev/null | awk '{print $1}'); [ "${s:-0}" -gt 536870912 ] && printf '%s\t%s\n' "$s" "$d"; done \
    | sort -rn | head -8 | awk -F'\t' '{printf "  %8.2f GiB  %s\n", $1/1073741824, $2}'
}

# ---------- admit ----------
do_admit() {
  local ok=0 hf gu ino
  hf=$(host_free_gib); gu=$(guest_used_gib); ino=$(inode_use_pct)
  say "=== 开轮准入 $(date -Is) ==="

  # 1 宿主余量（量不到 = 拒绝）
  if [ "$hf" = UNKNOWN ]; then
    note "宿主空间: UNKNOWN  -> 拒绝（读不到宿主 FreeSpace 就等于没有余量）"; ok=1
  elif awk -v a="$hf" -v b="$((BUDGET_GIB + HOST_RESERVE_GIB))" 'BEGIN{exit !(a>=b)}'; then
    note "宿主空间: ${hf} GiB >= $((BUDGET_GIB + HOST_RESERVE_GIB))  [OK]"
  else
    note "宿主空间: ${hf} GiB < $((BUDGET_GIB + HOST_RESERVE_GIB))  [拒绝]"; ok=1
  fi

  # 2 guest 用量
  if awk -v a="$gu" -v b="$GUEST_MAX_GB" 'BEGIN{exit !(a<b)}'; then
    note "guest 用量: ${gu} GB < ${GUEST_MAX_GB} GB  [OK]"
  else
    note "guest 用量: ${gu} GB >= ${GUEST_MAX_GB} GB  [拒绝]"; ok=1
  fi

  # 3 inode
  if [ "${ino:-100}" -lt 80 ]; then
    note "inode 使用: ${ino}% < 80%  [OK]"
  else
    note "inode 使用: ${ino}% >= 80%  [拒绝]"; ok=1
  fi

  # 4 上一轮遗留 profraw（必须为 0）
  local pn; pn=$(profraw_count)
  if [ "$pn" -eq 0 ]; then
    note "遗留 profraw: 0  [OK]"
  else
    note "遗留 profraw: ${pn} 个 -> 先 --prune --apply  [拒绝]"; ok=1
  fi

  # 5 vhdx 虚胖比（需宿主侧读 vhdx 尺寸，交给 wsl_vhdx_guard.ps1 -Status 交叉复核）
  note "vhdx 虚胖比: 请用 wsl_vhdx_guard.ps1 -Status 复核（要求 <= 1.3x）"

  if [ "$ok" -eq 0 ]; then say "=> ADMIT"; return 0; fi
  say "=> REJECT disk_precondition_failed"
  return 1
}

# ---------- prune ----------
do_prune() {
  local hf_before hf_after n_prof n_tmp
  hf_before=$(host_free_gib)
  say "=== 轮末清理 $(date -Is)  [$( [ $APPLY -eq 1 ] && echo APPLY || echo DRY-RUN )] ==="

  # 1 profraw + 其伴生 .d
  n_prof=$(profraw_count)
  note "profraw: ${n_prof} 个"
  if [ $APPLY -eq 1 ] && [ "$n_prof" -gt 0 ]; then
    find "$BASE" -xdev -type f \( -name '*.profraw' -o -name '*.profraw.d' \) -print -delete 2>/dev/null | tail -3
  fi

  # 2 tmpfs profraw 工作台
  n_tmp=$(ls -1 "$PROF_TMP" 2>/dev/null | wc -l)
  note "tmpfs 工作台: ${n_tmp} 个 -> $PROF_TMP"
  [ $APPLY -eq 1 ] && rm -rf "${PROF_TMP:?}"/* 2>/dev/null

  # 3 merge 中间产物
  note "profdata.tmp / *.tmp: $(find "$BASE" -xdev -type f -name '*.profdata.*' -o -name '*.profdata.tmp' 2>/dev/null | wc -l) 个"
  [ $APPLY -eq 1 ] && find "$BASE" -xdev -type f \( -name '*.profdata.tmp' -o -name '*.profdata.*.tmp' \) -delete 2>/dev/null

  # 3b /tmp 类目录里的 profraw 残留（runs/ 视野之外，最容易漏）
  say "--- /tmp 类目录清理（只删 *.profraw*，其余只报告）---"
  for t in $TMP_DIRS; do
    [ -d "$t" ] || continue
    local tn; tn=$(timeout 30 find "$t" -xdev -type f -name '*.profraw*' 2>/dev/null | wc -l)
    note "$(printf '%-10s profraw 残留 %s 个' "$t" "$tn")"
    if [ $APPLY -eq 1 ] && [ "$tn" -gt 0 ]; then
      timeout 120 find "$t" -xdev -type f -name '*.profraw*' -delete 2>/dev/null
      note "  已删除"
    fi
    # 只报告大子目录，不自动删（可能是别的任务在用 /tmp）
    timeout 20 find "$t" -xdev -mindepth 1 -maxdepth 1 -type d 2>/dev/null | while read -r sd; do
      local g; g=$(timeout 10 du -sxB1 "$sd" 2>/dev/null | awk '{printf "%.2f", $1/1073741824}')
      [ -n "$g" ] && awk -v x="$g" 'BEGIN{exit !(x>0.5)}' && note "  大目录 ${g} GiB  $sd  (人工确认后手动删)"
    done
  done

  # 4 日志：>64 MiB 的截成"末 N MiB + 关键词行"
  say "--- 日志瘦身（阈值 64 MiB，保留末 ${LOG_KEEP_MIB} MiB + 关键词）---"
  find "$BASE" -xdev -type f -name '*.log' -size +64M 2>/dev/null | while read -r f; do
    local sz; sz=$(du -m "$f" | awk '{print $1}')
    note "$(printf '%6s MiB  %s' "$sz" "$f")"
    if [ $APPLY -eq 1 ]; then
      local keep="$f.keep.gz"
      { tail -c "$((LOG_KEEP_MIB*1048576))" "$f" 2>/dev/null;
        grep -a -E 'ERROR|SUMMARY|==[0-9]+==|deadly|timeout|leak|CRASH|#[0-9]+.*cov:' "$f" 2>/dev/null | tail -20000; } \
        | gzip -1 > "$keep" && rm -f "$f"
      note "  -> $(du -h "$keep" | awk '{print $1}')  $keep"
    fi
  done

  # 5 attempts/ 只留证据
  say "--- attempts/ 瘦身（只留 manifest/round_report/gate/harnesses/crashes）---"
  if [ -d "$BASE/attempts" ] || find "$BASE" -xdev -maxdepth 2 -type d -name 'attempts' 2>/dev/null | grep -q .; then
    find "$BASE" -xdev -type d -name 'attempts' 2>/dev/null | while read -r ab; do
      note "$ab = $(dir_gib "$ab") GiB"
      for a in "$ab"/*/; do
        [ -d "$a" ] || continue
        for junk in corpus corpus_shared seeds logs transcripts state global_layer.json; do
          [ -e "$a/$junk" ] || continue
          note "  drop $(printf '%8s GiB' "$(dir_gib "$a/$junk")")  $a$junk"
          [ $APPLY -eq 1 ] && rm -rf "${a:?}$junk"
        done
        # profraw 已在第 1 步清掉
      done
    done
  else
    note "(无 attempts/)"
  fi

  # 6 global_layer.json 截断
  find "$BASE" -xdev -type f -name 'global_layer.json' -size +2M 2>/dev/null | while read -r f; do
    note "truncate-target $(du -h "$f" | awk '{print $1}')  $f"
    if [ $APPLY -eq 1 ]; then
      head -c 262144 "$f" > "$f.trunc" && mv "$f.trunc" "$f"
      note "  -> 已截断至 256 KiB（保留头部，索引可用）"
    fi
  done

  # 7 fstrim（compact 前的必要动作）
  if [ $APPLY -eq 1 ]; then
    if [ "$(id -u)" -eq 0 ]; then fstrim -v / 2>&1 | sed 's/^/  /'
    else note "跳过 fstrim（非 root）：请执行 sudo fstrim -av"; fi
  fi

  hf_after=$(host_free_gib)
  say "--- 结果 ---"
  note "宿主剩余: ${hf_before} -> ${hf_after} GiB"
  note "遗留 profraw: $(profraw_count) 个（验收要求 = 0）"
  note "注意：guest 内删除不会缩小 ext4.vhdx —— 回收宿主空间必须跑 wsl_vhdx_guard.ps1 -Compact"
}

# ---------- watch ----------
do_watch() {
  local prev='' prev_t=0 now_t hf lvl
  say "=== 预算看门狗（Ctrl-C 结束）阈值: 60/75/85/95% of ${BUDGET_GIB} GiB, 宿主预留 ${HOST_RESERVE_GIB} GiB ==="
  while :; do
    now_t=$(date +%s); hf=$(host_free_gib)
    local used; used=$(dir_gib "$(latest_round_dir)")
    lvl=0
    awk -v u="$used" -v b="$BUDGET_GIB" 'BEGIN{exit !(u/b>=0.60)}' && lvl=1
    awk -v u="$used" -v b="$BUDGET_GIB" 'BEGIN{exit !(u/b>=0.75)}' && lvl=2
    awk -v u="$used" -v b="$BUDGET_GIB" 'BEGIN{exit !(u/b>=0.85)}' && lvl=3
    awk -v u="$used" -v b="$BUDGET_GIB" 'BEGIN{exit !(u/b>=0.95)}' && lvl=4
    if [ "$hf" != UNKNOWN ] && awk -v a="$hf" 'BEGIN{exit !(a<40)}'; then lvl=4; fi

    local advice='正常'
    case $lvl in
      1) advice='L1: -verbosity=0 / profraw 强制 /dev/shm / 停 corpus_shared 并入' ;;
      2) advice='L2: 跳过全量 coverage，只用增量签名+cover / 截断 global_layer.json' ;;
      3) advice='L3: SIGINT 优雅停 fuzzer，不做 coverage，落 crashes+清单+degraded' ;;
      4) advice='L4: SIGKILL -> sync -> 清 tmpfs -> disk_abort -> 暂停 campaign' ;;
    esac
    printf '%s  round=%sGiB(%s%%)  host_free=%sGiB  L%d  %s\n' \
      "$(date +%H:%M:%S)" "$used" "$(awk -v u="$used" -v b="$BUDGET_GIB" 'BEGIN{printf "%.0f", u*100/b}')" \
      "$hf" "$lvl" "$advice"

    if [ -n "$prev" ] && [ "$hf" != UNKNOWN ] && [ "$prev" != UNKNOWN ]; then
      awk -v a="$prev" -v b="$hf" -v dt="$((now_t-prev_t))" \
        'BEGIN{ r=(a-b)/(dt/60.0); if (r>0.5) printf "  !! 宿主下降速率 %.2f GiB/min (>0.5) —— 三个采样点后应触发 L4\n", r }'
    fi
    prev="$hf"; prev_t="$now_t"
    sleep 30
  done
}

case "$MODE" in
  audit) do_audit ;;
  admit) do_admit ;;
  prune) do_prune ;;
  watch) do_watch ;;
esac
