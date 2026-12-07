"""The isolated iOS 13 A12 build and direct boot sequence.

iOS 13 deliberately has its own copy of the legacy iBoot construction path.
That prevents a future iOS 13 experiment from changing iOS 12 behavior.
"""
from __future__ import annotations

import json
import shutil


BOOTARGS = '-v debug=0x2014e rd=md0 wdt=-1'
RUNTIME_BOOTARGS = '-v debug=0x2014e rd=md0 wdt=-1'
PATCH_STATUS = 'experimental_unverified'
OBSERVE_POST_BOOT_USB = True

FIRMWARE_SETTLE_SECONDS = 2
RAMDISK_SETTLE_SECONDS = 3
DEVICETREE_SETTLE_SECONDS = 2
RESTORE_SEP_SETTLE_SECONDS = 4
KERNEL_SETTLE_SECONDS = 2
BOOTARGS_SETTLE_SECONDS = 1


def settle(recovery, seconds, label):
    method = getattr(recovery, 'settle', None)
    if method is not None:
        method(seconds, label)


def diff_ranges(left, right):
    if len(left) != len(right):
        raise ValueError('补丁前后的 iBoot 长度不一致')
    ranges, start = [], None
    for index, (before, after) in enumerate(zip(left, right)):
        if before != after and start is None:
            start = index
        elif before == after and start is not None:
            ranges.append([start, index - start])
            start = None
    if start is not None:
        ranges.append([start, len(left) - start])
    return ranges


def patch_iboot(assets, profile, selection, stock, pre, candidate, run_dir,
                *, primitives, run, require, build_error):
    """Keep iOS 13's established Cryptic/Kairos construction path local."""
    del primitives, build_error
    cryptic = run([assets / 'tools/iBoot64Patcher_cryptic', run_dir / 'iBEC.raw', pre],
                  check=False)
    require(pre.is_file() and pre.stat().st_size > 0,
            'Cryptic 未生成候选文件，无法继续')
    kairos = run([assets / 'tools/kairos', pre, candidate, '-b', BOOTARGS], check=False)
    require(candidate.is_file() and candidate.stat().st_size > 0,
            'Kairos 未生成候选文件，无法继续')
    before, after = pre.read_bytes(), candidate.read_bytes()
    cryptic_diff, kairos_diff = diff_ranges(stock, before), diff_ranges(before, after)
    findings = []
    if cryptic.returncode:
        findings.append('Cryptic 返回非零状态')
    if kairos.returncode:
        findings.append('Kairos 返回非零状态')
    if not cryptic_diff:
        findings.append('Cryptic 没有产生改动')
    if not kairos_diff:
        findings.append('Kairos 没有产生改动')
    if BOOTARGS.encode() + b'\0' not in after:
        findings.append('未找到预期的 Ramdisk 启动参数')
    findings.append('此 iOS 13 iBoot 的补丁位置尚未完成针对性实机验证')
    final = run_dir / 'iBoot.patched.bin'
    shutil.copyfile(candidate, final)
    (run_dir / 'patch-result.json').write_text(json.dumps({
        'status': PATCH_STATUS, 'ios_major': '13', 'findings': findings,
        'cryptic_diffs': cryptic_diff, 'kairos_diffs': kairos_diff,
    }, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    print('\niOS 13 独立补丁：{} / {} / {}'.format(
        profile['device'], selection['version'], selection['build']), flush=True)
    for item in findings:
        print(' - ' + item, flush=True)
    print('调试模式：保留警告并继续制作。', flush=True)
    return final, PATCH_STATUS


def set_temporary_bootargs(recovery, rejected_error):
    try:
        recovery.execute('setenvnp boot-args ' + RUNTIME_BOOTARGS,
                         '设置本次 iOS 13 启动参数（setenvnp）')
        return 'setenvnp'
    except rejected_error:
        recovery.execute('setenv boot-args ' + RUNTIME_BOOTARGS,
                         '设置本次 iOS 13 启动参数（setenv 回退）')
        return 'setenv'


def send_chain(recovery, chain, expected, *, image_names, send_firmware, rejected_error):
    """Send the complete non-persistent iOS 13 direct-iBEC chain."""
    order = tuple(expected['firmware_components'])
    for component in order:
        if component != 'RestoreTrustCache':
            send_firmware(recovery, chain, component)
            settle(recovery, FIRMWARE_SETTLE_SECONDS,
                   '等待 {} 生效'.format(component))
    if 'RestoreTrustCache' in order:
        send_firmware(recovery, chain, 'RestoreTrustCache')
        settle(recovery, FIRMWARE_SETTLE_SECONDS, '等待 RestoreTrustCache 生效')
    recovery.upload(chain, 'ramdisk.img4')
    settle(recovery, RAMDISK_SETTLE_SECONDS, '等待 Ramdisk 接收完成')
    recovery.execute('ramdisk', '注册 Ramdisk')
    recovery.upload(chain, image_names['DeviceTree'])
    recovery.execute('devicetree', '应用 DeviceTree')
    settle(recovery, DEVICETREE_SETTLE_SECONDS, '等待 DeviceTree 生效')
    recovery.upload(chain, image_names['RestoreSEP'])
    recovery.execute('rsepfirmware', '注册 RestoreSEP')
    settle(recovery, RESTORE_SEP_SETTLE_SECONDS, '等待 RestoreSEP 生效')
    recovery.upload(chain, image_names['KernelCache'])
    settle(recovery, KERNEL_SETTLE_SECONDS, '等待 KernelCache 接收完成')
    recovery.bootargs_setter = set_temporary_bootargs(recovery, rejected_error)
    settle(recovery, BOOTARGS_SETTLE_SECONDS, '等待临时启动参数生效')
    return recovery.execute('bootx', '启动内核', final=True)
