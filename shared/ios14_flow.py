"""The preserved v22 A12 iOS 14 iBoot build and direct-iBEC handoff.

This path intentionally has no point-release switch.  It retains the original
A12 builder's fail-closed static iBoot boot-argument selection patch and its
firmware-first upload sequence, rather than mixing it with a later live-env
handoff experiment.
"""
from __future__ import annotations

import json
import plistlib
import re
import shutil


# Exact v22 A12 argument string; its structural patch changes the iBoot path
# consumed by bootx, so no dynamic setenv/setenvnp command is sent later.
BOOTARGS = '-v debug=0x2014e rd=md0 wdt=-1'
PATCH_STATUS = 'ios14_bootargs_path_verified'
OBSERVE_POST_BOOT_USB = True
RAMDISK_SETTLE_SECONDS = 2
RAMDISK_PAYLOAD_MODE = 'ios14-early'
EARLY_HELPER_MARKER = '__A12_RAMDISK_EXPECTED_MACHINE__'


def install_ramdisk_payload(assets, profile, mount, *, require, build_error):
    """Install the v22-style iOS 14 Data unlock before Dropbear starts.

    This belongs to the iOS 14 major-version flow rather than to an individual
    phone directory or point release.  The selected product identifier is
    substituted into the shell helper only as a local, in-Ramdisk identity
    guard; no ECID, installed-version comparison, or NVRAM state is used.
    """
    expected_machine = profile['device']
    require(re.fullmatch(r'(?:iPhone|iPad)[0-9]+,[0-9]+', expected_machine) is not None,
            'iOS 14 启动辅助程序的机型标识无效')
    template = assets / 'input/mount_filesystems.ios14-early'
    wrapper = assets / 'input/restored_external.ios14-early'
    helper_target = mount / 'usr/bin/mount_filesystems'
    wrapper_target = mount / 'usr/bin/a12-ios14-early-start'
    launchd = mount / 'System/Library/LaunchDaemons/com.apple.restored_external.plist'
    require(template.is_file() and not template.is_symlink() and template.stat().st_size > 0,
            '缺少 iOS 14 早期 Data 解锁辅助程序')
    require(wrapper.is_file() and not wrapper.is_symlink() and wrapper.stat().st_size > 0,
            '缺少 iOS 14 restored_external 启动包装器')
    require(helper_target.is_file() and not helper_target.is_symlink(),
            'SSH 载荷缺少普通 mount_filesystems 文件')
    require(not wrapper_target.exists() and not wrapper_target.is_symlink(),
            'Ramdisk 中已有未预期的 iOS 14 启动包装器')
    require(launchd.is_file() and not launchd.is_symlink(),
            'Ramdisk 缺少普通 com.apple.restored_external 启动项')
    source = template.read_text(encoding='utf-8')
    require(source.count(EARLY_HELPER_MARKER) == 1,
            'iOS 14 早期 Data 解锁辅助程序模板无效')
    helper_target.write_text(source.replace(EARLY_HELPER_MARKER, expected_machine), encoding='utf-8')
    helper_target.chmod(helper_target.stat().st_mode | 0o755)
    shutil.copyfile(wrapper, wrapper_target)
    wrapper_target.chmod(wrapper_target.stat().st_mode | 0o755)
    try:
        record = plistlib.loads(launchd.read_bytes())
    except (TypeError, ValueError) as error:
        raise build_error('无法读取 Ramdisk 的 restored_external 启动项') from error
    require(isinstance(record, dict), 'Ramdisk 的 restored_external 启动项不是字典')
    require(record.get('Label') == 'com.apple.restored_external' and
            record.get('ProgramArguments') == ['/usr/local/bin/restored_external'],
            'iOS 14 Ramdisk 的 restored_external 启动结构不匹配')
    record['ProgramArguments'] = ['/bin/bash', '/usr/bin/a12-ios14-early-start']
    encoded = plistlib.dumps(record, fmt=plistlib.FMT_BINARY, sort_keys=False)
    try:
        checked = plistlib.loads(encoded)
    except (TypeError, ValueError) as error:
        raise build_error('iOS 14 restored_external 启动项序列化失败') from error
    require(checked.get('ProgramArguments') == ['/bin/bash', '/usr/bin/a12-ios14-early-start'],
            'iOS 14 restored_external 启动项写入前校验失败')
    launchd.write_bytes(encoded)
    require(plistlib.loads(launchd.read_bytes()).get('ProgramArguments') ==
            ['/bin/bash', '/usr/bin/a12-ios14-early-start'],
            'iOS 14 restored_external 启动项写入后校验失败')
    print('iOS 14：已加入启动前 Gigalocker / Preboot SEP / Data 解锁流程。', flush=True)
    return RAMDISK_PAYLOAD_MODE


def settle(recovery, seconds, label):
    """Use the runtime's logged delay when available; stay test-friendly."""
    method = getattr(recovery, 'settle', None)
    if method is not None:
        method(seconds, label)


def console_barrier(recovery, label):
    """Use the v22 iBoot-console barrier when the runtime provides it."""
    method = getattr(recovery, 'console_barrier', None)
    if method is not None:
        method(label)


def patch_iboot(assets, profile, selection, stock, pre, candidate, run_dir,
                *, primitives, run, require, build_error):
    """Build an iOS 14 iBoot without requiring an early static-only layout.

    ``primitives`` is passed in by the generic builder so this file remains an
    isolated policy layer rather than creating a second copy of the binary
    parsers.  Every mutation remains structurally checked against the selected
    decrypted iBEC before it is packaged.
    """
    try:
        pre_bytes, signature = primitives.patch_ios14_img4_signature(stock)
        kairos_input, mask = primitives.mask_img4_for_kairos(pre_bytes)
    except primitives.PatchError as error:
        raise build_error('iOS 14 结构化 iBoot 补丁拒绝此输入：{}'.format(error)) from error

    pre.write_bytes(pre_bytes)
    safe_input = run_dir / 'iBEC.kairos-no-rsa'
    safe_input.write_bytes(kairos_input)
    print('iOS 14 兼容补丁：已定位 Image4 回调；跳过旧 RSA 查找器。', flush=True)
    result = run([assets / 'tools/kairos', safe_input, candidate], check=False)
    require(result.returncode == 0 and candidate.is_file() and candidate.stat().st_size > 0,
            'Kairos 未生成 iOS 14 候选文件，无法继续')
    require('Could not find IMG4 string' in result.stdout and
            'Error patching out RSA signature check' in result.stdout,
            'Kairos 未确认跳过旧 RSA 查找器；为防止错误写入，已停止制作')

    try:
        after = primitives.restore_img4_after_kairos(candidate.read_bytes(), mask)
        kairos = primitives.verify_kairos_debug_only(pre_bytes, after)
        after, bootargs = primitives.patch_ios14_effective_bootargs(after, BOOTARGS)
    except primitives.PatchError as error:
        raise build_error('iOS 14 iBoot 的启动参数结构校验未通过：{}'.format(error)) from error

    offset = signature['patch_offset']
    require(after[offset:offset + 4] == pre_bytes[offset:offset + 4],
            'Kairos 覆盖了已验证的 Image4 签名补丁')
    candidate.write_bytes(after)
    final = run_dir / 'iBoot.patched.bin'
    shutil.copyfile(candidate, final)
    (run_dir / 'patch-result.json').write_text(json.dumps({
        'status': PATCH_STATUS,
        'device': profile['device'], 'board': profile['board'],
        'version': selection['version'], 'build': selection['build'],
        'signature_patch': signature,
        'kairos_img4_mask_offset': mask['offset'],
        'kairos_debug_changes': kairos, 'effective_bootargs_patch': bootargs,
        'note': ('The selected decrypted iBEC was checked on the host. '
                 'No phone was contacted, and no persistent boot environment was written.'),
    }, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')

    print('iOS 14 启动参数：已验证 {}；bootx 使用固定路径。'.format(
        bootargs['method']), flush=True)
    print('iOS 14 启动链：沿用 v22 A12 固件优先顺序；不发送动态 setenv。', flush=True)
    print('启动参数补丁不会写入 NVRAM 或 saveenv。', flush=True)
    return final, PATCH_STATUS


def send_chain(recovery, chain, expected, *, image_names, send_firmware, rejected_error):
    """Send the v22 A12 firmware-first iOS 14 startup sequence exactly."""
    del rejected_error
    order = tuple(expected['firmware_components'])
    for component in order:
        send_firmware(recovery, chain, component)
        console_barrier(recovery, '确认 {} 已完成'.format(component))
    recovery.upload(chain, 'ramdisk.img4')
    recovery.execute('ramdisk', '注册 Ramdisk')
    console_barrier(recovery, '确认 Ramdisk 已注册')
    settle(recovery, RAMDISK_SETTLE_SECONDS, '等待 Ramdisk 注册完成')
    recovery.upload(chain, image_names['DeviceTree'])
    recovery.execute('devicetree', '应用 DeviceTree')
    console_barrier(recovery, '确认 DeviceTree 已应用')
    recovery.upload(chain, image_names['RestoreSEP'])
    recovery.execute('rsepfirmware', '注册 RestoreSEP')
    console_barrier(recovery, '确认 RestoreSEP 已注册')
    recovery.upload(chain, image_names['KernelCache'])
    console_barrier(recovery, 'bootx 前读取 iBoot 控制台')
    return recovery.execute('bootx', '启动内核', final=True)
