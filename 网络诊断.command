#!/bin/bash
set -uo pipefail
PKG_ROOT="$(cd "$(dirname "$0")" && pwd)"
find_python() {
    local candidate
    for candidate in "$(command -v python3 || true)" /usr/local/bin/python3 /usr/bin/python3; do
        [[ -n "$candidate" && -x "$candidate" ]] || continue
        if "$candidate" -I -c 'import sys; sys.exit(0 if sys.version_info >= (3,9) else 1)' >/dev/null 2>&1; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}
mkdir -p "$PKG_ROOT/network-diagnostics" || exit 1
RUN_DIR="$(mktemp -d "$PKG_ROOT/network-diagnostics/check-XXXXXX")" || exit 1
exec > >(tee "$RUN_DIR/network.log") 2>&1
if py="$(find_python 9)"; then
    "$py" -I -B -u "$PKG_ROOT/shared/diagnose_network.py"
    status=$?
else
    echo '未找到可用的 Python 3.9 或更高版本。'
    status=1
fi
echo
echo "诊断日志：$RUN_DIR/network.log"
echo '可以把此日志发回排查；日志不包含 ECID 或代理地址。'
printf '按回车关闭窗口… '
IFS= read -r unused || true
exit "$status"
