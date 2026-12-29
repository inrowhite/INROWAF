#!/bin/sh
# 在隔离的本机实例上运行集成测试，临时凭据每次重新生成。
set -eu
cd "$(dirname "$0")/.."
export PYTHONDONTWRITEBYTECODE=1
python3 deploy/check-config.py nginx.conf
python3 -m unittest discover -s tests -p 'test_*.py'
python3 tests/ci_engine.py
python3 tests/mode_ci.py
python3 tests/rule_parity.py
