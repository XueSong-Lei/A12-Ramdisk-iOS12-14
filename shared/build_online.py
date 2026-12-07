#!/usr/bin/env python3
"""Build one selected A12-family SSH Ramdisk on the host.

The builder only prepares files from the selected Restore IPSW.  It neither
talks to a phone nor records ECID.  Shared binaries and payload assets live in
``assets``; each selected model receives a separate state/results directory.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


HERE = Path(__file__).resolve().parent
fw = load_module('a12_firmware_source', HERE / 'firmware_source.py')
ios14 = load_module('a12_iboot14', HERE / 'iboot14.py')
ios12_flow = load_module('a12_ios12_flow', HERE / 'ios12_flow.py')
ios13_flow = load_module('a12_ios13_flow', HERE / 'ios13_flow.py')
ios14_flow = load_module('a12_ios14_flow', HERE / 'ios14_flow.py')
BUILD_FLOWS = {'12': ios12_flow, '13': ios13_flow, '14': ios14_flow}
TOOLS = ('img4', 'iBoot64Patcher_cryptic', 'kairos', 'gtar', 'trustcache')
BASE_COMPONENTS = {
    'DeviceTree': ('devicetree.img4', 'rdtr'),
    'KernelCache': ('kernelcache.img4', 'rkrn'),
    # Preserve the selected IPSW RestoreSEP payload type.  Runtime registers
    # it with rsepfirmware only for the iOS 14 path.
    'RestoreSEP': ('sep-firmware.img4', 'sepi'),
    'AOP': ('AOP.img4', 'aopf'),
    'ANE': ('ANE.img4', 'anef'),
    'AVE': ('AVE.img4', 'avef'),
    'ISP': ('ISP.img4', 'ispf'),
    'GFX': ('GFX.img4', 'gfxf'),
    'SIO': ('SIO.img4', 'siof'),
    'WCHFirmwareUpdater': ('WCHFirmwareUpdater.img4', 'wchf'),
}
FIRMWARE_ORDER = ('ANE', 'AOP', 'AVE', 'GFX', 'ISP',
                  'RestoreTrustCache', 'SIO', 'WCHFirmwareUpdater')
# The v22-static baseline intentionally rejects chains created by the later
# live-environment handoff experiments.
BOOT_PROTOCOL = 'a12-classic-direct-boot-v5-v22-static-early-data'


class BuildError(Exception):
    pass


class Tee:
    def __init__(self, original, log):
        self.original, self.log = original, log

    def write(self, data):
        self.original.write(data)
        self.log.write(data)
        self.flush()
        return len(data)

    def flush(self):
        self.original.flush()
        self.log.flush()

    def isatty(self):
        return self.original.isatty()


def require(value, message):
    if not value:
        raise BuildError(message)


def state_set(root, name, value):
    folder = root / 'state'
    folder.mkdir(parents=True, exist_ok=True)
    try:
        text = str(Path(value).resolve().relative_to(root.resolve()))
    except ValueError:
        text = str(Path(value).resolve())
    descriptor, temporary_name = tempfile.mkstemp(prefix='.' + name + '.', dir=str(folder))
    os.close(descriptor)
    temporary = Path(temporary_name)
    try:
        temporary.write_text(text + '\n', encoding='utf-8')
        os.replace(temporary, folder / name)
    finally:
        if temporary.exists():
            temporary.unlink()


def run(argv, *, secret=False, check=True, cwd=None):
    display = [str(item) for item in argv]
    if secret and '-k' in display:
        display[display.index('-k') + 1] = '[公开密钥已省略]'
    print('+ ' + ' '.join(display), flush=True)
    result = subprocess.run([str(item) for item in argv], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, errors='replace',
                            cwd=str(cwd) if cwd is not None else None)
    if result.stdout:
        print(result.stdout.rstrip(), flush=True)
    if check and result.returncode:
        raise BuildError('{} 退出状态为 {}'.format(Path(argv[0]).name, result.returncode))
    return result


def prepare_tools(assets):
    for name in TOOLS:
        path = assets / 'tools' / name
        require(path.is_file() and path.stat().st_size > 0, '缺少工具：{}'.format(name))
        path.chmod(path.stat().st_mode | 0o755)
        run(['/usr/bin/xattr', '-d', 'com.apple.quarantine', path], check=False)


def resolve_im4m(assets, state_root, profile):
    """Resolve the T8020 ticket for the selected A12 build."""
    filename = profile.get('im4m', 'IM4M_0x8020')
    require(profile.get('cpid') == 0x8020 and filename == 'IM4M_0x8020',
            'IM4M 配置无效')
    candidates = (state_root / 'state' / filename, assets / 'input' / filename)
    path = next((item for item in candidates
                 if item.is_file() and not item.is_symlink() and item.stat().st_size > 0), None)
    if path is None:
        raise BuildError('缺少 {}；请完整解压 A12-Ramdisk 后重试'.format(filename))
    data = path.read_bytes()
    require(data, 'IM4M 文件为空')
    return path, data, hashlib.sha256(data).hexdigest()


def imported_ibec_key(state_root):
    """Read an optional public iBEC key from this profile's state only."""
    path = state_root / 'state' / 'public-ibec-key'
    if not path.exists():
        return None
    require(path.is_file() and not path.is_symlink(), '导入的 iBEC key 文件无效')
    value = ''.join(path.read_text(encoding='ascii').split())
    require(fw.KEY_HEX.fullmatch(value), '导入的 iBEC key 格式无效')
    return value.lower()


def patch_iboot(assets, profile, selection, firmware, run_dir):
    original, pre, candidate = [run_dir / name for name in
                                ('iBEC.raw', 'iBEC.prepatched', 'iBEC.candidate')]
    ibec = firmware / 'components' / Path(*fw.safe_member(selection['components']['iBEC']).parts)
    key = (firmware / 'ibec-key.txt').read_text(encoding='ascii').strip()
    require(fw.KEY_HEX.fullmatch(key), 'iBEC 解密资料格式错误')
    run([assets / 'tools/img4', '-i', ibec, '-o', original, '-k', key], secret=True)
    stock = original.read_bytes()
    board_stem = profile['ibec'].split('.')[1].encode('ascii')
    require(128 * 1024 <= len(stock) <= 8 * 1024 * 1024 and
            board_stem in stock[:640] and b'iBoot-' in stock[:1024],
            '解密的 iBEC 不符合所选板型；停止制作')
    major = selection['version'].split('.', 1)[0]
    flow = BUILD_FLOWS.get(major)
    require(flow is not None, '不支持的 iOS 大版本：{}'.format(major))
    return flow.patch_iboot(
        assets, profile, selection, stock, pre, candidate, run_dir,
        primitives=ios14, run=run, require=require, build_error=BuildError)


def trustcache_entries(path):
    data = path.read_bytes()
    require(len(data) >= 24, 'trustcache 文件太短')
    version, count = int.from_bytes(data[:4], 'little'), int.from_bytes(data[20:24], 'little')
    require(version == 1 and len(data) == 24 + count * 22, 'trustcache 版本或长度不符合预期')
    return {data[index:index + 22] for index in range(24, len(data), 22)}


def verify_img4(path, fourcc, im4m):
    data = path.read_bytes()
    tag, begin, end = fw.der_node(data, 0, len(data))
    require(tag == 0x30 and end == len(data), '{} IMG4 外层格式无效'.format(path.name))
    parts = fw.der_children(data, begin, end)
    require(len(parts) == 3 and parts[0][0] == 0x16 and
            data[parts[0][1]:parts[0][2]] == b'IMG4' and
            parts[1][0] == 0x30 and parts[2][0] == 0xa0 and
            data[parts[2][1]:parts[2][2]] == im4m,
            '{} IMG4 封装或 IM4M 不符'.format(path.name))
    payload = fw.der_children(data, parts[1][1], parts[1][2])
    require(len(payload) >= 4 and data[payload[0][1]:payload[0][2]] == b'IM4P' and
            data[payload[1][1]:payload[1][2]] == fourcc.encode('ascii') and
            payload[3][0] == 4, '{} 组件类型不符'.format(path.name))


def component_source(firmware, selection, name):
    return firmware / 'components' / Path(*fw.safe_member(selection['components'][name]).parts)


def build(root, profile, selection, firmware, run_dir, asset_root):
    root, assets = Path(root), Path(asset_root)
    major = selection['version'].split('.', 1)[0]
    flow = BUILD_FLOWS.get(major)
    require(flow is not None, '不支持的 iOS 大版本：{}'.format(major))
    prepare_tools(assets)
    im4m_path, im4m, im4m_sha256 = resolve_im4m(assets, root, profile)
    patch, patch_status = patch_iboot(assets, profile, selection, firmware, run_dir)
    chain = run_dir / 'bootchain'
    chain.mkdir()
    shutil.copyfile(patch, chain / 'iBoot.patched.bin')
    build_components = tuple(name for name in selection['components']
                             if name not in ('iBEC', 'RestoreRamDisk', 'RestoreTrustCache'))
    require(set(build_components).issubset(BASE_COMPONENTS),
            '固件清单包含无法封装的启动组件')
    for name in build_components:
        destination, fourcc = BASE_COMPONENTS[name]
        source = component_source(firmware, selection, name)
        command = [assets / 'tools/img4', '-i', source, '-o', chain / destination]
        if name in ('DeviceTree', 'KernelCache'):
            command += ['-T', fourcc]
        run(command + ['-M', im4m_path])
        verify_img4(chain / destination, fourcc, im4m)

    ramdisk = run_dir / 'ramdisk.dmg'
    run([assets / 'tools/img4', '-i', component_source(firmware, selection, 'RestoreRamDisk'),
         '-o', ramdisk])
    require(ramdisk.stat().st_size >= 1024 * 1024, 'Ramdisk 镜像太小')
    megabytes = max(210, (ramdisk.stat().st_size + 1048575) // 1048576 + 160)
    run(['/usr/bin/hdiutil', 'resize', '-size', '{}m'.format(megabytes), ramdisk])
    mount = run_dir / 'mount'
    mount.mkdir()
    mounted = False
    try:
        mounted = True
        run(['/usr/bin/hdiutil', 'attach', '-nobrowse', '-owners', 'off', '-mountpoint', mount, ramdisk])
        run([assets / 'tools/gtar', '-x', '--no-overwrite-dir',
             '-f', assets / 'input/ssh-backup.tar.gz', '-C', mount])
        target = mount / 'usr/bin/mount_filesystems'
        installer = getattr(flow, 'install_ramdisk_payload', None)
        if installer is None:
            helper = assets / 'input/mount_filesystems.disabled'
            require(helper.is_file() and helper.stat().st_size > 0,
                    '缺少通用 Ramdisk 启动辅助脚本')
            require(target.is_file() and not target.is_symlink(),
                    'SSH 载荷缺少普通 mount_filesystems 文件')
            shutil.copyfile(helper, target)
            target.chmod(target.stat().st_mode | 0o755)
            payload_mode = 'disabled'
        else:
            payload_mode = installer(assets, profile, mount, require=require, build_error=BuildError)
        # payload-files.json is an intentional runtime asset, not a report to
        # discard while packaging.  This verifies the extracted SSH payload.
        run(['/usr/bin/perl', assets / 'check-build.pl', 'payload', assets, mount,
             run_dir / 'payload-check.json', payload_mode, profile['device']])
        trustcache = run_dir / 'trustcache.bin'
        run([assets / 'tools/img4', '-i', component_source(firmware, selection, 'RestoreTrustCache'),
             '-o', trustcache])
        stock = trustcache_entries(trustcache)
        names = (assets / 'input/payload-signed-files.txt').read_text(encoding='utf-8').splitlines()
        require(names, 'SSH 签名文件清单为空')
        files = [mount / Path(*fw.safe_member(name).parts) for name in names if name]
        require(all(item.is_file() and not item.is_symlink() for item in files),
                'SSH 签名文件缺失')
        run([assets / 'tools/trustcache', 'append', '-u', '0', trustcache] + files)
        appended = trustcache_entries(trustcache)
        require(stock.issubset(appended) and len(appended) > len(stock),
                '生成的 trustcache 不完整')
        run(['/usr/bin/hdiutil', 'detach', mount])
        mounted = False
    finally:
        if mounted:
            run(['/usr/bin/hdiutil', 'detach', mount], check=False)
    run(['/usr/bin/hdiutil', 'resize', '-sectors', 'min', ramdisk])
    with ramdisk.open('rb') as disk:
        disk.seek(1024)
        require(disk.read(4) in (b'H+\x00\x04', b'HX\x00\x05'),
                'Ramdisk 不是预期的 HFS+/HFSX 原始镜像')
    for destination, source, fourcc in (
            ('ramdisk.img4', ramdisk, 'rdsk'), ('trustcache.img4', trustcache, 'rtsc')):
        run([assets / 'tools/img4', '-i', source, '-o', chain / destination,
             '-A', '-T', fourcc, '-M', im4m_path])
        verify_img4(chain / destination, fourcc, im4m)

    firmware_components = [name for name in FIRMWARE_ORDER if name in selection['components']]
    artifacts = sorted(path.name for path in chain.iterdir()
                       if path.is_file() and not path.is_symlink())
    metadata = {
        'device': profile['device'], 'board': profile['board'],
        'cpid': profile['cpid'], 'bdid': profile['bdid'],
        'version': selection['version'], 'build': selection['build'],
        'target_version': selection['target_version'],
        'firmware_source': 'ipsw', 'boot_protocol': BOOT_PROTOCOL,
        'iboot_size': (chain / 'iBoot.patched.bin').stat().st_size,
        'patch_status': patch_status, 'im4m_sha256': im4m_sha256,
        'firmware_components': firmware_components, 'artifacts': artifacts,
        'ramdisk_payload_mode': payload_mode,
    }
    (chain / 'build-info.json').write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    state_set(root, 'last-build', chain)
    print('\nRAMDISK_BUILD_READY：{} ({})；补丁状态：{}'.format(
        selection['version'], selection['build'], patch_status), flush=True)
    print('启动文件：{}'.format(chain), flush=True)
    return chain


def main(argv=None):
    parser = argparse.ArgumentParser(description='为所选 A12 家族机型在线制作 SSH Ramdisk')
    parser.add_argument('--device', choices=sorted(fw.PROFILES), required=True)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--assets-root', type=Path, required=True)
    args = parser.parse_args(argv)
    root, assets = args.root.resolve(), args.assets_root.resolve()
    profile = fw.PROFILES[args.device]
    old_stdout, old_stderr, log = sys.stdout, sys.stderr, None
    try:
        require(platform.system() == 'Darwin' and platform.machine() == 'x86_64',
                '此工具需要 Intel Mac')
        require(assets.is_dir(), '共享工具资源目录不存在')
        results = root / 'results'
        results.mkdir(parents=True, exist_ok=True)
        run_dir = Path(tempfile.mkdtemp(prefix='build-', dir=str(results)))
        state_set(root, 'last-run', run_dir)
        log = (run_dir / 'build.log').open('w', encoding='utf-8', buffering=1)
        sys.stdout, sys.stderr = Tee(old_stdout, log), Tee(old_stderr, log)
        print('结果目录：{}'.format(run_dir), flush=True)
        require(shutil.disk_usage(results).free >= 2 * 1024 * 1024 * 1024,
                '请至少预留 2 GiB 空间')
        print('联网查询 {} 的 Restore IPSW 与公开 iBEC 资料；不发送 ECID。'.format(
            profile['device']), flush=True)
        catalog, keys = fw.fetch_catalog(profile), fw.fetch_keys()
        manual_key = imported_ibec_key(root)
        if manual_key:
            print('已找到本机型状态目录中的公开 iBEC key；仍会在解密后核对板型。', flush=True)
        chosen = fw.prompt_selection(catalog, keys, profile, manual_key)
        if chosen is None:
            print('已取消制作。', flush=True)
            return 2
        target, release = chosen
        firmware = run_dir / 'firmware'
        selection = fw.prepare(profile, target, release, keys, firmware, manual_key)
        build(root, profile, selection, firmware, run_dir, assets)
        return 0
    except (fw.FirmwareError, BuildError, OSError, ValueError, KeyError) as error:
        print('\n制作未完成：{}'.format(error), file=sys.stderr, flush=True)
        return 1
    except KeyboardInterrupt:
        print('\n已中断；请先检查结果目录和镜像卸载情况。', file=sys.stderr, flush=True)
        return 130
    finally:
        sys.stdout, sys.stderr = old_stdout, old_stderr
        if log is not None:
            log.close()


if __name__ == '__main__':
    raise SystemExit(main())
