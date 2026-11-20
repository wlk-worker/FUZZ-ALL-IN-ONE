#!/usr/bin/env python3
"""对照组：不改任何东西。用来量"没有缺陷时会不会报假阳性"。

如果对照组报出了 candidate，说明 triage 或 harness 有系统性问题，
那么基准测试的 PASS 就不可信。
"""
import sys
print("control：不注入任何缺陷（源代码保持原样）")
