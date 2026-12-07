"""The preserved iOS 12 A12 build and direct boot sequence.

This is deliberately independent from the iOS 13 and iOS 14 modules.  It
keeps the ramdisk-first sequence from the earlier successful A12 workflow:
Ramdisk, peripheral firmware, DeviceTree, TrustCache, Kernel, then bootx.
"""
from __future__ import annotations

import json
import shutil


BOOTARGS = '-v debug=0x2014e rd=md0 wdt=-1'
PATCH_STATUS = 'experimental_unverified'
OBSERVE_POST_BOOT_USB = False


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
    """Keep iOS 12's established Cryptic/Kairos construction path local."""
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
    findings.append('此 iOS 12 iBoot 的补丁位置尚未完成针对性实机验证')
    final = run_dir / 'iBoot.patched.bin'
    shutil.copyfile(candidate, final)
    (run_dir / 'patch-result.json').write_text(json.dumps({
        'status': PATCH_STATUS, 'ios_major': '12', 'findings': findings,
        'cryptic_diffs': cryptic_diff, 'kairos_diffs': kairos_diff,
    }, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    print('\niOS 12 独立补丁：{} / {} / {}'.format(
        profile['device'], selection['version'], selection['build']), flush=True)
    for item in findings:
        print(' - ' + item, flush=True)
    print('调试模式：保留警告并继续制作。', flush=True)
    return final, PATCH_STATUS


def send_chain(recovery, chain, expected, *, image_names, send_firmware, rejected_error):
    """Send the preserved earlier iOS 12 direct-iBEC startup chain."""
    del rejected_error
    order = tuple(expected['firmware_components'])
    recovery.upload(chain, image_names['DeviceTree'])
    recovery.execute('devicetree', '应用 DeviceTree')
    recovery.upload(chain, 'ramdisk.img4')
    settle(recovery, 2, '等待 Ramdisk 传送完成')
    recovery.execute('ramdisk', '注册 Ramdisk')
    if 'RestoreTrustCache' in order:
        send_firmware(recovery, chain, 'RestoreTrustCache')
    for component in ('AOP', 'ANE', 'AVE', 'ISP', 'GFX', 'SIO'):
        if component in order:
            send_firmware(recovery, chain, component)
    recovery.upload(chain, image_names['KernelCache'])
    return recovery.execute('bootx', '启动内核', final=True)
