#!/bin/bash
# Shared menu for every supported T8020/A12 iPhone and iPad profile.
# State is isolated per profile.
set -uo pipefail

A12_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE="${1:-}"
ASSETS_ROOT="$A12_ROOT/assets"
STATE_ROOT="$A12_ROOT/devices/model-state/$PROFILE"

case "$PROFILE" in
    xr)
        TITLE='iPhone XR'
        IDENTITY='iPhone11,8 / n841ap'
        MAJORS='12、13、14'
        ;;
    xsmax114)
        TITLE='iPhone XS Max'
        IDENTITY='iPhone11,4 / d331ap'
        MAJORS='12、13、14'
        ;;
    xsmax)
        TITLE='iPhone XS Max'
        IDENTITY='iPhone11,6 / d331pap'
        MAJORS='12、13、14'
        ;;
    xs)
        TITLE='iPhone XS'
        IDENTITY='iPhone11,2 / d321ap'
        MAJORS='12、13、14'
        ;;
    ipadmini5wifi)
        TITLE='iPad mini（第 5 代）Wi‑Fi'
        IDENTITY='iPad11,1 / j210ap'
        MAJORS='12、13、14'
        ;;
    ipadmini5cellular)
        TITLE='iPad mini（第 5 代）蜂窝版'
        IDENTITY='iPad11,2 / j211ap'
        MAJORS='12、13、14'
        ;;
    ipadair3wifi)
        TITLE='iPad Air（第 3 代）Wi‑Fi'
        IDENTITY='iPad11,3 / j217ap'
        MAJORS='12、13、14'
        ;;
    ipadair3cellular)
        TITLE='iPad Air（第 3 代）蜂窝版'
        IDENTITY='iPad11,4 / j218ap'
        MAJORS='12、13、14'
        ;;
    ipad8wifi)
        TITLE='iPad（第 8 代）Wi‑Fi'
        IDENTITY='iPad11,6 / j171aap'
        MAJORS='14'
        ;;
    ipad8cellular)
        TITLE='iPad（第 8 代）蜂窝版'
        IDENTITY='iPad11,7 / j172aap'
        MAJORS='14'
        ;;
    *)
        echo '未知的机型配置。'
        exit 2
        ;;
esac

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

pause_menu() {
    local ignored
    printf '\n按回车返回菜单… '
    IFS= read -r ignored || true
}

run_runtime() {
    local py
    py="$(find_python)" || { echo '需要 Python 3.9 或更高版本。'; return 2; }
    "$py" -I -B -u "$A12_ROOT/shared/model_runtime.py" --profile "$PROFILE" \
        --root "$STATE_ROOT" --assets-root "$ASSETS_ROOT" "$@"
}

build_selected() {
    local py
    py="$(find_python)" || { echo '联网制作需要 Python 3.9 或更高版本。'; return 2; }
    "$py" -I -B -u "$A12_ROOT/shared/build_online.py" --device "$PROFILE" \
        --root "$STATE_ROOT" --assets-root "$ASSETS_ROOT"
}

environment_info() {
    # Keep braces around values adjacent to full-width punctuation.  The
    # system /bin/bash on some older macOS installations otherwise treats
    # the next non-ASCII byte as part of the variable name under set -u.
    echo "机型：${TITLE}（${IDENTITY}）"
    echo "可制作版本：iOS ${MAJORS}"
    /usr/bin/sw_vers 2>/dev/null || true
    echo "工具资源：${ASSETS_ROOT}"
    if find_python >/dev/null; then
        echo "Python：$(find_python)"
        "$(find_python)" --version
    else
        echo 'Python 3.9+：未找到'
    fi
    for name in irecovery iproxy sshpass img4 kairos trustcache; do
        [[ -s "${ASSETS_ROOT}/tools/${name}" ]] && echo "工具 ${name}：可用" || echo "工具 ${name}：缺失"
    done
}

import_prompt() {
    local path
    echo '输入本机型在线制作结果的 build-xxxx 文件夹或 bootchain 文件夹。'
    printf '路径（留空取消）：'
    IFS= read -r path || return
    [[ -n "$path" ]] || return 0
    case "$path" in '~/'*) path="$HOME/${path#\~/}" ;; esac
    run_runtime import "$path"
}

import_ibec_key() {
    local path target value
    echo '导入已核对的公开 iBEC key（96 个十六进制字符）；仅在当前机型状态目录保存。'
    printf 'key 文件路径（留空取消）：'
    IFS= read -r path || return
    [[ -n "$path" ]] || return 0
    case "$path" in '~/'*) path="$HOME/${path#\~/}" ;; esac
    if [[ ! -f "$path" || -L "$path" || ! -s "$path" ]]; then
        echo '文件不存在、是链接或为空，未导入。'
        return 1
    fi
    value="$(/usr/bin/tr -d '[:space:]' < "$path")"
    if [[ ! "$value" =~ ^[0-9A-Fa-f]{96}$ ]]; then
        echo 'key 文件不是 96 个十六进制字符，未导入。'
        return 1
    fi
    target="$STATE_ROOT/state/public-ibec-key"
    printf '%s\n' "$value" > "$target"
    /bin/chmod 600 "$target"
    echo '已导入当前机型的公开 iBEC key；制作时会在解密后核对板型。'
}

erase_ramdisk() {
    local answer
    echo '这会设置“下次重启时抹除全部内容与设置”的标志。'
    echo '照片、账户、激活文件和 Media 中的文件都会在下次重启后清空。'
    printf '确认清空这台设备，请输入 ERASE；其他输入取消：'
    IFS= read -r answer || return
    if [[ "$answer" != ERASE ]]; then
        echo '已取消，未发送抹除指令。'
        return 0
    fi
    run_runtime erase ERASE
}

show_menu() {
    printf '\n=======================================================\n'
    echo " ${TITLE}（${IDENTITY}）· SSH Ramdisk / iOS ${MAJORS}"
    echo '-输入选项，再按回车-'
    echo '======================================================='
    run_runtime status
    echo
    echo ' S  查看环境与当前启动文件'
    echo ' 1  选择版本并制作 SSH Ramdisk'
    echo ' 2  启动 Ramdisk（确保已经 PWN）'
    echo ' 3  挂载 System（只读）/ Data（直接读写并验证）'
    echo ' 4  进入手机 SSH 终端，并开启 2222 转发'
    echo ' 5  导入并选用以前的启动文件'
    echo ' K  导入当前机型缺失版本所需的公开 iBEC key'
    echo ' L  在 Finder 打开当前结果'
    echo ' D  诊断 USB / SSH 连接（只查询）'
    echo ' B  向 Ramdisk 发送重启命令'
    echo ' E  向 Ramdisk 发送抹除命令'
    echo ' Q  返回机型选择'
    echo
    echo '2222 转发仅在选 4 时开启；3 会直接验证 Data 读写。'
    printf '请选择：'
}

main() {
    local choice code
    mkdir -p "$STATE_ROOT/state" "$STATE_ROOT/results" || return
    while true; do
        show_menu
        IFS= read -r choice || break
        case "$choice" in
            s|S) environment_info ;;
            1) build_selected ;;
            2) run_runtime boot ;;
            3) run_runtime mount ;;
            4) run_runtime ssh ;;
            5) import_prompt ;;
            k|K) import_ibec_key ;;
            l|L)
                echo "结果：${STATE_ROOT}/results"
                [[ "$(uname -s)" == Darwin ]] && /usr/bin/open "${STATE_ROOT}/results"
                ;;
            d|D) run_runtime diagnose ;;
            b|B) run_runtime reboot ;;
            e|E) erase_ramdisk ;;
            q|Q) break ;;
            *) echo '请输入菜单中的选项。'; continue ;;
        esac
        code=$?
        [[ "$code" == 0 ]] || printf '本项返回状态：%s。请查看最近结果。\n' "$code"
        pause_menu
    done
}

main "$@"
