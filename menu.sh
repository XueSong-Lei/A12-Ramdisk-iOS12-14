#!/bin/bash
set -uo pipefail
A12_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
while true; do
    printf '\n========================================\n'
    echo ' A12 SSH Ramdisk 工具菜单'
    echo ' 本次服务的是哪款设备？'
    echo ' ── iPhone ──'
    echo ' 1   iPhone XR（iPhone11,8 / n841ap）'
    echo ' 2   iPhone XS（iPhone11,2 / d321ap）'
    echo ' 3   iPhone XS Max（iPhone11,4 / d331ap）'
    echo ' 4   iPhone XS Max（iPhone11,6 / d331pap）'
    echo ' ── iPad ──'
    echo ' 5   iPad mini（第 5 代）Wi‑Fi（iPad11,1 / j210ap）'
    echo ' 6   iPad mini（第 5 代）蜂窝版（iPad11,2 / j211ap）'
    echo ' 7   iPad Air（第 3 代）Wi‑Fi（iPad11,3 / j217ap）'
    echo ' 8   iPad Air（第 3 代）蜂窝版（iPad11,4 / j218ap）'
    echo ' 9   iPad（第 8 代）Wi‑Fi（iPad11,6 / j171aap）'
    echo ' 10  iPad（第 8 代）蜂窝版（iPad11,7 / j172aap）'
    echo ' Q   退出'
    printf '请选择：'
    IFS= read -r device_choice || break
    case "$device_choice" in
        1) /bin/bash "$A12_ROOT/devices/model-menu.sh" xr ;;
        2) /bin/bash "$A12_ROOT/devices/model-menu.sh" xs ;;
        3) /bin/bash "$A12_ROOT/devices/model-menu.sh" xsmax114 ;;
        4) /bin/bash "$A12_ROOT/devices/model-menu.sh" xsmax ;;
        5) /bin/bash "$A12_ROOT/devices/model-menu.sh" ipadmini5wifi ;;
        6) /bin/bash "$A12_ROOT/devices/model-menu.sh" ipadmini5cellular ;;
        7) /bin/bash "$A12_ROOT/devices/model-menu.sh" ipadair3wifi ;;
        8) /bin/bash "$A12_ROOT/devices/model-menu.sh" ipadair3cellular ;;
        9) /bin/bash "$A12_ROOT/devices/model-menu.sh" ipad8wifi ;;
        10) /bin/bash "$A12_ROOT/devices/model-menu.sh" ipad8cellular ;;
        q|Q) break ;;
        *) echo '请输入 1 至 10，或 Q。' ;;
    esac
done
