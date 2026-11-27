#!/bin/bash
# 优先读本项目 .env；不存在再回退到 ~/FuzzAgent/.env。
# 只导出 OPENAI_* 三项，不打印任何值。
# 用法：source /home/wlk/fuzz-all-in-one/scripts/llm-env.sh
__ff_self="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
__ff_root="$(cd "$__ff_self/.." && pwd)"
if [ -n "${FUZZAGENT_ENV:-}" ]; then
  __ff_env="$FUZZAGENT_ENV"
elif [ -f "$__ff_root/.env" ]; then
  __ff_env="$__ff_root/.env"
else
  __ff_env="$HOME/FuzzAgent/.env"
fi
if [ -f "$__ff_env" ]; then
  while IFS= read -r __line || [ -n "$__line" ]; do
    case "$__line" in
      OPENAI_API_KEY=*|OPENAI_BASE_URL=*|OPENAI_MODEL=*)
        __k="${__line%%=*}"
        __v="${__line#*=}"
        __v="${__v%$'\r'}"
        __v="${__v%\"}"; __v="${__v#\"}"
        __v="${__v%\'}"; __v="${__v#\'}"
        export "$__k=$__v"
        ;;
    esac
  done < "$__ff_env"
fi
unset __ff_self __ff_root __ff_env __line __k __v 2>/dev/null
