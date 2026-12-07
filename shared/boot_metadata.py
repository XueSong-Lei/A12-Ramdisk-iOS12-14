"""Validate a locally built A12-family boot chain before it is sent."""
import json
from pathlib import Path
import re


class MetadataError(Exception):
    pass


BOOT_PROTOCOL = 'a12-classic-direct-boot-v5-v22-static-early-data'
ALLOWED_FIRMWARE = frozenset((
    'AOP', 'ANE', 'AVE', 'GFX', 'ISP', 'SIO', 'WCHFirmwareUpdater',
    'RestoreTrustCache',
))
REQUIRED_ARTIFACTS = frozenset((
    'iBoot.patched.bin', 'devicetree.img4', 'ramdisk.img4',
    'trustcache.img4', 'kernelcache.img4', 'sep-firmware.img4',
))


def require(value, message):
    if not value:
        raise MetadataError(message)


def _existing_regular_file(chain, name):
    path = chain / name
    return path.is_file() and not path.is_symlink() and path.stat().st_size > 0


def bind(chain, expected, confirm_experimental=False):
    """Read and bind only the chain selected for the current model/board.

    The check deliberately has no ECID field or external lookup. It prevents
    using a different board's boot materials while preserving per-profile
    dynamic state under ``devices/model-state``.
    """
    chain = Path(chain)
    path = chain / 'build-info.json'
    require(path.is_file() and not path.is_symlink(),
            '启动文件缺少 build-info.json；请用菜单 1 重新制作')
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        raise MetadataError('启动文件元数据无法读取') from exc
    require(data.get('device') == expected.get('device') and
            data.get('board') == expected.get('board'),
            '启动文件机型或板型与当前选项不符')
    require(data.get('cpid') == expected.get('cpid') and
            data.get('bdid') == expected.get('bdid'),
            '启动文件芯片或板号与当前选项不符')
    version, build = data.get('version'), data.get('build')
    require(isinstance(version, str) and
            re.fullmatch(r'(?:12|13|14)\.\d+(?:\.\d+)?', version),
            '启动文件的版本无效')
    require(version != '14.8.1', '当前工具不提供该版本的启动文件')
    require(isinstance(build, str) and re.fullmatch(r'[0-9A-Za-z]+', build),
            '启动文件的构建号无效')
    size = data.get('iboot_size')
    require(isinstance(size, int) and 128 * 1024 <= size <= 8 * 1024 * 1024 and
            _existing_regular_file(chain, 'iBoot.patched.bin') and
            (chain / 'iBoot.patched.bin').stat().st_size == size,
            '启动文件的 iBoot 长度不符')
    require(data.get('firmware_source', 'ipsw') == 'ipsw',
            '此工具只接受从 Restore IPSW 制作的启动文件')
    status = data.get('patch_status')
    require(status in ('ios14_bootargs_path_verified',
                       'ios14_runtime_bootargs_verified',
                       'experimental_unverified'),
            '启动文件缺少可识别的 iBoot 补丁状态')
    if status == 'experimental_unverified':
        print('注意：{} ({}) 的 iBoot 仍是实验性补丁；启动结果须以本次日志为准。'.format(
            version, build), flush=True)
        if confirm_experimental:
            print('调试模式：已跳过实验性启动的交互确认。', flush=True)
    artifacts = data.get('artifacts')
    require(isinstance(artifacts, list) and set(REQUIRED_ARTIFACTS).issubset(artifacts) and
            all(isinstance(name, str) and _existing_regular_file(chain, name)
                for name in artifacts),
            '启动文件组件不完整')
    firmware = data.get('firmware_components')
    require(isinstance(firmware, list) and len(firmware) == len(set(firmware)) and
            set(firmware).issubset(ALLOWED_FIRMWARE),
            '启动文件的 iBoot 固件顺序无效')
    for component in firmware:
        image = ('trustcache.img4' if component == 'RestoreTrustCache'
                 else component + '.img4')
        require(_existing_regular_file(chain, image),
                '启动文件缺少 {} 对应的 IMG4'.format(component))
    protocol = data.get('boot_protocol')
    require(protocol == BOOT_PROTOCOL,
            '启动文件不是当前 A12 通用启动顺序；请用菜单 1 重新制作')
    expected.update(ios=version, build=build, iboot_size=size,
                    patch_status=status, artifacts=artifacts,
                    firmware_components=tuple(firmware),
                    boot_protocol=protocol)
    return expected
