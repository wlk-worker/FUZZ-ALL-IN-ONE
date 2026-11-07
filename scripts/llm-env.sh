#!/bin/bash
# 从 ~/FuzzAgent/.env 读取 LLM 凭据（不复制、不打印任何值）。
# 用法：source ~/rustfuzz/scripts/llm-env.sh
# 只取 OPENAI_* 三项，GITHUB_TOKEN 等不导出。
__ff_env="${FUZZAGENT_ENV:-$HOME/FuzzAgent/.env}"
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
unset __ff_env __line __k __v 2>/dev/null
