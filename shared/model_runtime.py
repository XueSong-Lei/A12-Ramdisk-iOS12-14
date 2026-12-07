#!/usr/bin/env python3
"""Shared runtime for dynamic A12 iPhone and iPad profiles.

This module deliberately keeps the model selection, DFU identity checks and
build metadata together. It does not bind boot materials to an ECID or restore firmware.
Its mount action keeps System read-only while it makes one bounded Data RW
attempt after the product/board and SSH Ramdisk identity are verified.  The
sole NVRAM write is the separately selected, explicitly confirmed erase
action, which arms the old next-reboot erase flag and never reboots by itself.
"""
from __future__ import annotations

import argparse
import ctypes
import importlib.util
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import shlex
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time


SHARED = Path(__file__).resolve().parent
PROJECT = SHARED.parent


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fw = load_module('model_runtime_firmware_source', SHARED / 'firmware_source.py')
metadata = load_module('model_runtime_boot_metadata', SHARED / 'boot_metadata.py')
ios12_flow = load_module('model_runtime_ios12_flow', SHARED / 'ios12_flow.py')
ios13_flow = load_module('model_runtime_ios13_flow', SHARED / 'ios13_flow.py')
ios14_flow = load_module('model_runtime_ios14_flow', SHARED / 'ios14_flow.py')
RUNTIME_FLOWS = {'12': ios12_flow, '13': ios13_flow, '14': ios14_flow}

DFU_DNLOAD, CUSTOM_BOOT, DFU_CLRSTATUS = 1, 8, 4
TRANSFER_SIZE = 0x800
IMAGE_NAMES = {
    'DeviceTree': 'devicetree.img4', 'KernelCache': 'kernelcache.img4',
    'RestoreSEP': 'sep-firmware.img4', 'RestoreTrustCache': 'trustcache.img4',
    'AOP': 'AOP.img4', 'ANE': 'ANE.img4', 'AVE': 'AVE.img4',
    'ISP': 'ISP.img4', 'GFX': 'GFX.img4', 'SIO': 'SIO.img4',
    'WCHFirmwareUpdater': 'WCHFirmwareUpdater.img4',
}
RUNTIME_TOOLS = ('irecovery', 'iproxy', 'sshpass')
MODEL_NAMES = {
    'xr': 'iPhone XR',
    'xsmax114': 'iPhone XS Max',
    'xsmax': 'iPhone XS Max',
    'xs': 'iPhone XS',
    'ipadmini5wifi': 'iPad mini（第 5 代）Wi‑Fi',
    'ipadmini5cellular': 'iPad mini（第 5 代）蜂窝版',
    'ipadair3wifi': 'iPad Air（第 3 代）Wi‑Fi',
    'ipadair3cellular': 'iPad Air（第 3 代）蜂窝版',
    'ipad8wifi': 'iPad（第 8 代）Wi‑Fi',
    'ipad8cellular': 'iPad（第 8 代）蜂窝版',
}


class Stop(RuntimeError):
    pass


def require(value, message):
    if not value:
        raise Stop(message)


def runtime_flow(expected):
    major = str(expected.get('ios', '')).split('.', 1)[0]
    flow = RUNTIME_FLOWS.get(major)
    require(flow is not None, '启动文件使用了不支持的 iOS 大版本：{}'.format(major))
    return flow


def should_observe_post_boot_usb(expected):
    """Each major-version flow declares its own post-boot observation policy."""
    return runtime_flow(expected).OBSERVE_POST_BOOT_USB


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')


def command(argv, *, timeout=30, input_bytes=None, env=None, check=True):
    result = subprocess.run([str(item) for item in argv], input=input_bytes,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            timeout=timeout, env=env)
    output = result.stdout.decode('utf-8', errors='replace')
    if check:
        require(result.returncode == 0,
                '{} 退出状态为 {}：{}'.format(Path(argv[0]).name, result.returncode, output.strip()))
    return result.returncode, output


def ensure_macos():
    require(platform.system() == 'Darwin' and platform.machine() == 'x86_64',
            '此工具包目标为 Intel Mac；当前没有向手机发送任何内容')


def prepare_runtime_tools(assets):
    """Restore the macOS launch state lost when a ZIP is unpacked.

    The online builder already prepares img4/Kairos/gtar.  Recovery and SSH
    tools are first used only after that build succeeds, so they need their
    own preparation step instead of relying on archive permission metadata.
    """
    for name in RUNTIME_TOOLS:
        path = assets / 'tools' / name
        require(path.is_file() and path.stat().st_size > 0,
                '缺少运行工具：{}'.format(name))
        path.chmod(path.stat().st_mode | 0o755)
        # Finder and browser downloads can additionally attach a quarantine
        # attribute.  Clearing it mirrors the builder's existing treatment of
        # bundled tools and is local to this package; a missing attribute is
        # harmless.
        if platform.system() == 'Darwin':
            subprocess.run(['/usr/bin/xattr', '-d', 'com.apple.quarantine', str(path)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           check=False)


def profile_for(key):
    require(key in MODEL_NAMES and key in fw.PROFILES, '未知的机型配置')
    profile = dict(fw.PROFILES[key])
    require(fw.ramdisk_build_enabled(profile), '此机型尚未具备制作路径')
    require(profile.get('bdid') is not None and profile.get('cpid') == 0x8020,
            '机型的 CPID 或板号不完整')
    return profile


def describe(key):
    profile = profile_for(key)
    return '{}（{} / {}）'.format(MODEL_NAMES[key], profile['device'], profile['board'])


def make_run(root, action):
    results = root / 'results'
    results.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=action + '-', dir=str(results)))


def state_set(root, name, value):
    state = root / 'state'
    state.mkdir(parents=True, exist_ok=True)
    try:
        value = str(Path(value).resolve().relative_to(root.resolve()))
    except ValueError:
        value = str(Path(value).resolve())
    descriptor, temporary_name = tempfile.mkstemp(prefix='.' + name + '.', dir=str(state))
    os.close(descriptor)
    temporary = Path(temporary_name)
    try:
        temporary.write_text(value + '\n', encoding='utf-8')
        os.replace(temporary, state / name)
    finally:
        if temporary.exists():
            temporary.unlink()


def state_get(root, name):
    path = root / 'state' / name
    require(path.is_file(), '请先制作或导入本机型的启动文件')
    value = path.read_text(encoding='utf-8').strip()
    require(value, '启动文件记录为空')
    result = Path(value)
    return result if result.is_absolute() else root / result


def resolve_chain(path):
    path = Path(path).expanduser().resolve()
    chain = path / 'bootchain' if (path / 'bootchain').is_dir() else path
    require(chain.is_dir(), '启动文件夹不存在：{}'.format(chain))
    return chain


def expected_for(profile):
    expected = {'device': profile['device'], 'board': profile['board'],
                'cpid': profile['cpid'], 'bdid': profile['bdid']}
    return expected


def load_selected(root, profile):
    chain = resolve_chain(state_get(root, 'last-build'))
    expected = expected_for(profile)
    try:
        expected = metadata.bind(chain, expected, confirm_experimental=True)
    except metadata.MetadataError as error:
        raise Stop('启动文件检查失败：{}'.format(error)) from error
    try:
        info = json.loads((chain / 'build-info.json').read_text(encoding='utf-8'))
    except (OSError, ValueError) as error:
        raise Stop('无法读取启动文件元数据') from error
    firmware_order = expected['firmware_components']
    require(all(component in IMAGE_NAMES for component in firmware_order),
            '启动文件包含未知的 iBoot 固件')
    expected['artifacts'] = info.get('artifacts')
    return chain, expected


def parse_query(text):
    return {key.strip(): value.strip() for key, value in
            re.findall(r'^([A-Z][A-Z0-9]*):\s*(.*?)\s*$', text, re.MULTILINE)}


def number(value):
    return int(value, 16)


def check_identity(info, profile, mode=None):
    try:
        cpid, bdid = number(info.get('CPID', '0')), number(info.get('BDID', 'ff'))
    except (TypeError, ValueError) as error:
        raise Stop('连接设备返回了无效的 CPID 或板号') from error
    require(cpid == profile['cpid'], '连接设备的 CPID 与所选机型不符')
    require(bdid == profile['bdid'], '连接设备的板号与所选机型不符')
    require(info.get('MODEL') == profile['board'] and info.get('PRODUCT') == profile['device'],
            '连接设备的产品标识或板型与所选机型不符')
    if mode:
        require(info.get('MODE', '').lower() == mode.lower(),
                '预期设备模式为 {}，实际为 {}'.format(mode, info.get('MODE', '未知')))
    if mode == 'DFU':
        require(info.get('PWND', '').strip('[]').lower() == 'usbliter8',
                '没有检测到 usbliter8 pwn DFU；没有上传启动文件')


def load_usb(assets):
    sys.path.insert(0, str(assets / 'vendor'))
    try:
        import usb.backend.libusb1
        import usb.core
        import usb.util
    except ImportError as error:
        raise Stop('缺少随包 USB Python 模块') from error
    library = assets / 'tools' / 'libusb-1.0.dylib'
    require(library.is_file(), '缺少随包 libusb')
    ctypes.CDLL(str(library))
    backend = usb.backend.libusb1.get_backend(find_library=lambda _: str(library))
    require(backend is not None, '无法加载随包 USB 后端')
    return usb, backend


def open_target(assets, profile):
    usb, backend = load_usb(assets)
    expected_cpid = r'CPID:0*{:X}'.format(profile['cpid'])
    expected_bdid = r'BDID:0*{:X}'.format(profile['bdid'])
    matches = []
    for dev in usb.core.find(find_all=True, idVendor=0x05AC, idProduct=0x1227, backend=backend):
        try:
            serial = dev.serial_number or ''
            valid = (re.search(r'(?:^|\s){}(?:\s|$)'.format(expected_cpid), serial, re.I) and
                     re.search(r'(?:^|\s){}(?:\s|$)'.format(expected_bdid), serial, re.I) and
                     'PWND:[usbliter8]' in serial)
            if valid:
                matches.append(dev)
            else:
                usb.util.dispose_resources(dev)
        except Exception:
            usb.util.dispose_resources(dev)
            raise
    require(len(matches) == 1,
            '需要恰好一台与所选机型相符的 usbliter8 DFU 设备，当前找到 {} 台'.format(len(matches)))
    return usb, matches[0]


def send_iboot(dev, data, expected_size):
    require(len(data) == expected_size, 'iBoot 文件长度与元数据不符')
    started = time.monotonic()
    for offset in range(0, len(data), TRANSFER_SIZE):
        require(time.monotonic() - started < 120, 'iBoot 上传超过 120 秒；没有发送启动请求')
        block = data[offset:offset + TRANSFER_SIZE]
        sent = dev.ctrl_transfer(0x21, DFU_DNLOAD, 0, 0, block, 1000)
        require(sent == len(block), 'iBoot 上传发生短传输')
    require(dev.ctrl_transfer(0x21, DFU_DNLOAD, 0, 0, None, 100) == 0,
            'iBoot 上传结束请求失败')
    events = []
    for name, request in (('CUSTOM_BOOT', CUSTOM_BOOT), ('DFU_CLRSTATUS', DFU_CLRSTATUS)):
        try:
            require(dev.ctrl_transfer(0x21, request, 0, 0, None, 100) == 0,
                    name + ' 返回异常')
            events.append({'request': name, 'acknowledged': True})
        except Exception as error:
            # It may leave DFU immediately.  Do not retry the boot request.
            events.append({'request': name, 'acknowledged': False, 'error': str(error)})
            break
    return events


class Recovery:
    def __init__(self, assets, profile, run_dir):
        self.assets, self.profile, self.run_dir = assets, profile, run_dir
        self.irecovery = assets / 'tools' / 'irecovery'
        self.counter = 0
        self.transfers = []

    def transfer(self, kind, label, **details):
        entry = {'step': len(self.transfers) + 1, 'kind': kind, 'label': label,
                 'status': 'starting'}
        entry.update(details)
        self.transfers.append(entry)
        return entry

    def query(self):
        self.counter += 1
        code, output = command([self.irecovery, '-v', '-q'], timeout=10, check=False)
        (self.run_dir / 'irecovery-query-{:02d}.log'.format(self.counter)).write_text(output, encoding='utf-8')
        return parse_query(output) if code == 0 else {}

    def wait_recovery(self):
        deadline, last_mode = time.monotonic() + 120, None
        while time.monotonic() < deadline:
            info = self.query()
            mode = info.get('MODE', '未检测到')
            if mode != last_mode:
                print('USB 模式：' + mode, flush=True)
                last_mode = mode
            if mode.lower() == 'recovery':
                check_identity(info, self.profile, 'Recovery')
                return info
            time.sleep(2)
        raise Stop('iBoot 后没有等到匹配的 Recovery 模式；后续组件未发送')

    def upload(self, chain, image):
        path = chain / image
        require(path.is_file() and path.stat().st_size > 0, '启动链缺少 ' + image)
        entry = self.transfer('upload', image, bytes=path.stat().st_size)
        print('启动链 {:02d}：上传 {}（{} KiB）…'.format(
            entry['step'], image, (path.stat().st_size + 1023) // 1024), flush=True)
        self.counter += 1
        code, output = command([self.irecovery, '-v', '-f', path], timeout=300, check=False)
        log = self.run_dir / 'irecovery-{:02d}.log'.format(self.counter)
        log.write_text(output, encoding='utf-8')
        accepted = code == 0 and 'Command completed successfully' in output
        entry.update(status='accepted' if accepted else 'rejected', log=log.name,
                     exit_code=code)
        if accepted:
            print('启动链 {:02d}：{} 已传送。'.format(entry['step'], image), flush=True)
        require(accepted, '上传 {} 未获 iBoot 明确成功回执；见 {}'.format(image, log.name))

    def execute(self, command_text, label, final=False, capture=False):
        entry = self.transfer('command', label, command=command_text)
        print('启动链 {:02d}：iBoot {}（{}）…'.format(
            entry['step'], label, command_text), flush=True)
        self.counter += 1
        code, output = command([self.irecovery, '-v', '-c', command_text], timeout=35, check=False)
        log = self.run_dir / 'irecovery-{:02d}.log'.format(self.counter)
        log.write_text(output, encoding='utf-8')
        accepted = code == 0 and 'Command completed successfully' in output
        entry.update(status='accepted' if accepted else 'rejected', log=log.name,
                     exit_code=code)
        if accepted:
            print('启动链 {:02d}：iBoot 已接受。'.format(entry['step']), flush=True)
        if final:
            return accepted
        require(accepted, '{} 未获 iBoot 明确成功回执；见 {}'.format(label, log.name))
        return output if capture else True

    def console_barrier(self, label):
        """Mirror the v22 ``irecovery -s /exit`` command barrier.

        ``-c`` reports USB delivery, whereas the interactive console lets
        iBoot flush a pending command and exposes loader diagnostics.  This
        sends only the client's local ``/exit`` command and never reboots or
        writes an iBoot variable.  A console that stays silent is recorded but
        does not cause a second transfer or boot attempt.
        """
        entry = self.transfer('console', label)
        self.counter += 1
        try:
            code, output = command([self.irecovery, '-s'], timeout=12,
                                   input_bytes=b'/exit\n', check=False)
        except subprocess.TimeoutExpired as error:
            code = None
            data = error.stdout or b''
            output = (data.decode('utf-8', errors='replace') if isinstance(data, bytes)
                      else str(data))
            output += '\n[控制台读取在 12 秒后由主机结束]\n'
        log = self.run_dir / 'console-{:02d}.log'.format(self.counter)
        log.write_text(output, encoding='utf-8')
        entry.update(status='completed' if code in (0, None) else 'rejected',
                     log=log.name, exit_code=code)
        if output.strip():
            print('--- iBoot 控制台：{} ---\n{}'.format(log.name, output.rstrip()), flush=True)
        fatal = re.search(
            r'(?im)^(?:error loading (?:kernelcache|devicetree|ramdisk)|'
            r'kernelcache not found|kernelcache too large|kernelcache image not valid|'
            r'ramdisk image not valid)\b', output)
        require(fatal is None, 'iBoot 控制台报告启动材料错误：{}；见 {}'.format(
            fatal.group(0) if fatal else 'unknown', log.name))
        return output

    def settle(self, seconds, label):
        """Record an intentional phase boundary from a version flow."""
        require(isinstance(seconds, int) and 0 < seconds <= 15,
                '启动链等待时间无效')
        print('启动链：{}（{} 秒）…'.format(label, seconds), flush=True)
        time.sleep(seconds)

def send_firmware(recovery, chain, component):
    image = IMAGE_NAMES[component]
    recovery.upload(chain, image)
    recovery.execute('firmware', '注册 ' + component)


def send_chain(recovery, chain, profile, expected):
    order = tuple(expected['firmware_components'])
    require(all(component in IMAGE_NAMES for component in order), '启动链固件顺序包含未知组件')
    print('Recovery 已就绪，开始逐项发送启动链。', flush=True)
    del profile
    return runtime_flow(expected).send_chain(
        recovery, chain, expected, image_names=IMAGE_NAMES,
        send_firmware=send_firmware, rejected_error=Stop)


def recv_exact(sock, length):
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        require(chunk, 'usbmuxd 关闭了连接')
        data.extend(chunk)
    return bytes(data)


def usbmux_devices():
    request = plistlib.dumps({'MessageType': 'ListDevices',
                              'ClientVersionString': 'A12-Ramdisk',
                              'ProgName': 'A12-Ramdisk',
                              'kLibUSBMuxVersion': 3})
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(5)
        sock.connect('/var/run/usbmuxd')
        sock.sendall(struct.pack('<IIII', len(request) + 16, 1, 8, 1) + request)
        length, version, kind, tag = struct.unpack('<IIII', recv_exact(sock, 16))
        require(16 <= length <= 1024 * 1024 and (version, kind, tag) == (1, 8, 1),
                'usbmuxd 返回格式异常')
        reply = plistlib.loads(recv_exact(sock, length - 16))
    require(isinstance(reply, dict) and isinstance(reply.get('DeviceList'), list),
            'usbmuxd 未返回设备列表')
    return reply['DeviceList']


def observe_post_boot_usb(recovery, elapsed_seconds):
    """Take a privacy-minimised, read-only post-boot USB snapshot.

    ``bootx`` has no completion response.  A missing SSH port alone cannot
    distinguish a kernel reset, a device that remained in Recovery, or a
    normal USB enumeration without the ramdisk service.  Keep only modes and
    counts; do not put a serial number or ECID into this report.
    """
    record = {'elapsed_seconds': max(0, int(elapsed_seconds))}
    try:
        info = recovery.query()
        record['irecovery'] = {key: info[key] for key in
                               ('MODE', 'PRODUCT', 'MODEL', 'CPID', 'BDID') if key in info}
        if not record['irecovery']:
            record['irecovery'] = {'mode': 'unavailable'}
    except Exception as error:
        record['irecovery_error'] = '{}: {}'.format(type(error).__name__, error)
    try:
        devices = usbmux_devices()
        connections = [entry.get('Properties', {}).get('ConnectionType', 'unknown')
                       for entry in devices]
        record['usbmux_device_count'] = len(devices)
        record['usbmux_connection_types'] = sorted(connections)
    except Exception as error:
        record['usbmux_error'] = '{}: {}'.format(type(error).__name__, error)
    return record


def one_usb_serial():
    devices = usbmux_devices()
    candidates = [entry.get('Properties', {}).get('SerialNumber') for entry in devices
                  if entry.get('Properties', {}).get('ConnectionType') == 'USB' and
                  entry.get('Properties', {}).get('SerialNumber')]
    require(len(candidates) == 1,
            '需要只连接一台 USB iPhone；当前可用 USB 设备数为 {}'.format(len(candidates)))
    return candidates[0]


FORWARD_PORT = 2222


def ssh_banner(port, timeout=2):
    """Return whether a loopback port is actively serving SSH."""
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=timeout) as sock:
            return sock.recv(128).startswith(b'SSH-')
    except OSError:
        return False


def forward_state_path(root):
    return root / 'state' / 'iproxy-2222.json'


def managed_forward_pid(root, assets):
    """Return our old 2222 proxy PID only after verifying its command line."""
    path = forward_state_path(root)
    try:
        state = json.loads(path.read_text(encoding='utf-8'))
        pid = int(state.get('pid'))
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return None
    if pid <= 1:
        return None
    process = subprocess.run(['/bin/ps', '-p', str(pid), '-o', 'command='],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             text=True, errors='replace', check=False)
    command_line = process.stdout.strip()
    tool = str((assets / 'tools' / 'iproxy').resolve())
    if process.returncode == 0 and tool in command_line and '{}:22'.format(FORWARD_PORT) in command_line:
        return pid
    return None


def stop_stale_forward(root, assets):
    """Stop only a proxy this tool can prove it started; never kill by port."""
    path = forward_state_path(root)
    pid = managed_forward_pid(root, assets)
    if pid is not None:
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        else:
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.1)
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def ensure_ssh_forward(root, assets, run_dir):
    """Leave a verified FinalShell-compatible 127.0.0.1:2222 forward alive."""
    report = {'port': FORWARD_PORT}
    if ssh_banner(FORWARD_PORT):
        report['status'] = 'reused_existing_ssh_forward'
    else:
        stop_stale_forward(root, assets)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                probe.bind(('127.0.0.1', FORWARD_PORT))
        except OSError as error:
            raise Stop('本机 2222 端口被非 SSH 程序占用：{}'.format(error)) from error
        serial = one_usb_serial()
        log_path = run_dir / 'iproxy-2222.log'
        with log_path.open('ab') as log:
            process = subprocess.Popen([str(assets / 'tools' / 'iproxy'), '-l', '-s', '127.0.0.1',
                                        '-u', serial, '{}:22'.format(FORWARD_PORT)],
                                       stdout=log, stderr=subprocess.STDOUT,
                                       start_new_session=True, close_fds=True)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and process.poll() is None:
            if ssh_banner(FORWARD_PORT):
                break
            time.sleep(0.25)
        if not ssh_banner(FORWARD_PORT):
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
            raise Stop('2222 转发没有收到 SSH 服务；见 {}'.format(log_path.name))
        state_path = forward_state_path(root)
        state_path.parent.mkdir(parents=True, exist_ok=True)
        write_json(state_path, {'pid': process.pid, 'port': FORWARD_PORT,
                                'tool': str((assets / 'tools' / 'iproxy').resolve())})
        report.update(status='started', pid=process.pid, log=log_path.name)
    write_json(run_dir / 'forward.json', report)
    print('2222 转发已就绪：FinalShell 使用 127.0.0.1:2222，root / alpine。', flush=True)
    return report


IDENTITY_SCRIPT = r'''
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
LC_ALL=C
export LC_ALL
echo MODEL_RUNTIME_IDENTITY_BEGIN
printf 'MODEL_RUNTIME_UID:%s\n' "$(/usr/bin/id -u)"
printf 'MODEL_RUNTIME_MACHINE:%s\n' "$(/usr/bin/uname -m)"
echo MODEL_RUNTIME_MOUNTS_BEGIN
/sbin/mount
echo MODEL_RUNTIME_MOUNTS_END
echo MODEL_RUNTIME_IDENTITY_END
'''.lstrip()


PROBE_SCRIPT = r'''
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
LC_ALL=C
export LC_ALL
echo MODEL_RUNTIME_PROBE_BEGIN
printf 'MODEL_RUNTIME_UID:%s\n' "$(/usr/bin/id -u)"
printf 'MODEL_RUNTIME_MACHINE:%s\n' "$(/usr/bin/uname -m)"
echo MODEL_RUNTIME_MOUNTS_BEGIN
/sbin/mount || exit 20
echo MODEL_RUNTIME_MOUNTS_END
APFS=/System/Library/Filesystems/apfs.fs/apfs.util
[ -x "$APFS" ] && [ -x /sbin/mount_apfs ] || { echo MODEL_RUNTIME_APFS_TOOLS_MISSING; exit 22; }
waited=0
while :; do
    count=0
    for dev in /dev/disk0s1s*; do [ -b "$dev" ] && count=$((count + 1)); done
    [ "$count" -ge 2 ] && break
    [ "$waited" -ge 90 ] && break
    /bin/sleep 5
    waited=$((waited + 5))
done
printf 'MODEL_RUNTIME_APFS_WAIT:%s:%s\n' "$waited" "$count"
found=0
for dev in /dev/disk0s1s*; do
    [ -b "$dev" ] || continue
    found=1
    printf 'MODEL_RUNTIME_VOLUME_BEGIN:%s\n' "$dev"
    "$APFS" -p "$dev" 2>&1
    rc=$?
    printf '\nMODEL_RUNTIME_VOLUME_END:%s:%s\n' "$dev" "$rc"
done
[ "$found" = 1 ] || echo MODEL_RUNTIME_NO_APFS_CHILDREN
echo MODEL_RUNTIME_PROBE_END
'''.lstrip()


MOUNT_SYSTEM_RO_DATA_RW_SCRIPT = r'''
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
LC_ALL=C
export LC_ALL
expected_machine=$1
system=$2
data=$3
if [ "$#" = 5 ]; then
    preboot=$4
    xart=$5
elif [ "$#" = 3 ]; then
    # iOS 12 exposes System/Data plus legacy auxiliary roles such as
    # Baseband Data and Hardware; it does not provide iOS 14's Preboot/xART
    # pair.  Mounting System/Data must not be blocked by that layout.
    preboot=
    xart=
else
    exit 90
fi
[ "$(/usr/bin/id -u)" = 0 ] && [ "$(/usr/bin/uname -m)" = "$expected_machine" ] || exit 91
APFS=/System/Library/Filesystems/apfs.fs/apfs.util
[ -x "$APFS" ] && [ -x /sbin/mount_apfs ] || exit 92

# An Apple restore ramdisk can contain precisely /mnt1/private/var as an
# empty placeholder.  It is safe to mount over that one layout; every other
# occupied target is rejected instead of being hidden by a mount.
safe_unmounted_target() {
    point=$1
    entries=$(/bin/ls -A "$point") || return 33
    [ -z "$entries" ] && return 0
    [ "$point" = /mnt1 ] || return 33
    private_entries=$(/bin/ls -A "$point/private" 2>/dev/null) || return 33
    var_entries=$(/bin/ls -A "$point/private/var" 2>/dev/null) || return 33
    [ "$entries" = private ] && [ -d "$point/private" ] && [ ! -L "$point/private" ] && \
        [ "$private_entries" = var ] && [ -d "$point/private/var" ] && \
        [ ! -L "$point/private/var" ] && [ -z "$var_entries" ]
}

mounted_readonly_here() {
    dev=$1 point=$2
    listing=$(/sbin/mount) || return 32
    at_point=$(printf '%s\n' "$listing" | /usr/bin/grep -F " on $point (")
    on_device=$(printf '%s\n' "$listing" | /usr/bin/grep -F "$dev on ")
    if [ -n "$at_point" ] || [ -n "$on_device" ]; then
        [ "$at_point" = "$on_device" ] || return 32
        case "$at_point" in
            "$dev on $point (apfs,"*|"$dev on $point/ (apfs,"*) ;;
            *) return 32 ;;
        esac
        case "$at_point" in *', read-only)'|*', read-only,'*) return 0 ;; *) return 32 ;; esac
    fi
    return 1
}

# Preboot must always be read-only.  xART is different: the normal iOS 14
# Gigalocker session leaves the verified xART volume writable until the
# Ramdisk ends.  Option 3 must accept that exact mapping rather than mistake
# a successfully prepared unlock session for a mount conflict.
mounted_apfs_here() {
    dev=$1 point=$2
    listing=$(/sbin/mount) || return 32
    at_point=$(printf '%s\n' "$listing" | /usr/bin/grep -F " on $point (")
    on_device=$(printf '%s\n' "$listing" | /usr/bin/grep -F "$dev on ")
    if [ -n "$at_point" ] || [ -n "$on_device" ]; then
        [ "$at_point" = "$on_device" ] || return 32
        case "$at_point" in
            "$dev on $point (apfs,"*|"$dev on $point/ (apfs,"*) return 0 ;;
            *) return 32 ;;
        esac
    fi
    return 1
}

mount_ro() {
    dev=$1 point=$2 label=$3
    [ -b "$dev" ] && [ -d "$point" ] && [ ! -L "$point" ] || return 30
    [ "$($APFS -p "$dev")" = "$label" ] || return 31
    mounted_readonly_here "$dev" "$point"
    mounted=$?
    [ "$mounted" = 0 ] && return 0
    [ "$mounted" = 1 ] || return "$mounted"
    safe_unmounted_target "$point" || return 33
    /sbin/mount_apfs -o rdonly "$dev" "$point" || return $?
    mounted_readonly_here "$dev" "$point"
}

mount_auxiliary_visible() {
    dev=$1 point=$2 label=$3
    [ -b "$dev" ] && [ -d "$point" ] && [ ! -L "$point" ] || return 30
    [ "$("$APFS" -p "$dev")" = "$label" ] || return 31
    mounted_apfs_here "$dev" "$point"
    mounted=$?
    [ "$mounted" = 0 ] && return 0
    [ "$mounted" = 1 ] || return "$mounted"
    safe_unmounted_target "$point" || return 33
    /sbin/mount_apfs -o rdonly "$dev" "$point" || return $?
    mounted_readonly_here "$dev" "$point"
}

data_current_mount() {
    dev=$1
    listing=$(/sbin/mount) || return 34
    at_point=$(printf '%s\n' "$listing" | /usr/bin/grep -F ' on /mnt2 (')
    on_device=$(printf '%s\n' "$listing" | /usr/bin/grep -F "$dev on ")
    if [ -n "$at_point" ] || [ -n "$on_device" ]; then
        [ "$at_point" = "$on_device" ] || return 35
        case "$at_point" in "$dev on /mnt2 (apfs,"*|"$dev on /mnt2/ (apfs,"*) ;; *) return 35 ;; esac
        printf '%s\n' "$at_point"
        return 0
    fi
    return 1
}

data_rw_mount_bounded() {
    dev=$1
    mount_mode=$2
    case "$mount_mode" in
        ios14)
            echo MODEL_RUNTIME_RW_MOUNT_METHOD:mount_apfs-R
            /sbin/mount_apfs -R "$dev" /mnt2 </dev/null >/dev/null 2>&1 &
            ;;
        legacy)
            echo MODEL_RUNTIME_RW_MOUNT_METHOD:mount-apfs-w
            /sbin/mount -t apfs -w "$dev" /mnt2 </dev/null >/dev/null 2>&1 &
            ;;
        *) return 42 ;;
    esac
    pid=$!
    waited=0
    while /bin/kill -0 "$pid" 2>/dev/null && [ "$waited" -lt 25 ]; do
        /bin/sleep 1
        waited=$((waited + 1))
    done
    if /bin/kill -0 "$pid" 2>/dev/null; then
        /bin/kill -TERM "$pid" 2>/dev/null || true
        /bin/sleep 2
        echo MODEL_RUNTIME_RW_TIMEOUT:25
        /bin/kill -0 "$pid" 2>/dev/null && echo MODEL_RUNTIME_RW_STILL_RUNNING:"$pid"
        return 124
    fi
    wait "$pid"
    rc=$?
    printf 'MODEL_RUNTIME_RW_MOUNT_EXIT:%s\n' "$rc"
    return "$rc"
}

data_readwrite_mount() {
    dev=$1
    mount_mode=$2
    [ -b "$dev" ] && [ -d /mnt2 ] && [ ! -L /mnt2 ] || return 36
    [ "$($APFS -p "$dev")" = Data ] || return 36
    line=$(data_current_mount "$dev")
    state=$?
    if [ "$state" = 0 ]; then
        case "$line" in
            *', read-only)'|*', read-only,'*)
                /sbin/umount /mnt2 || return $?
                data_current_mount "$dev" >/dev/null 2>&1
                remaining=$?
                [ "$remaining" = 1 ] || return "$remaining"
                safe_unmounted_target /mnt2 || return 37
                data_rw_mount_bounded "$dev" "$mount_mode" || return $?
                ;;
            *) echo MODEL_RUNTIME_DATA_RW_ALREADY ;;
        esac
    elif [ "$state" = 1 ]; then
        safe_unmounted_target /mnt2 || return 37
        data_rw_mount_bounded "$dev" "$mount_mode" || return $?
    else
        return "$state"
    fi
    line=$(data_current_mount "$dev") || return $?
    case "$line" in *', read-only)'|*', read-only,'*) return 38 ;; esac
    # A read-write APFS mount is confirmed from the kernel mount table above.
    # Do not create even a temporary file: the user chooses all subsequent
    # mutations from the SSH terminal.
    echo MODEL_RUNTIME_DATA_RW_MOUNT_CONFIRMED
}

show_ios14_early_unlock_log() {
    path=/mnt7/.a12-ios14-early.log
    echo MODEL_RUNTIME_IOS14_EARLY_LOG_BEGIN
    if [ -f "$path" ] && [ ! -L "$path" ]; then
        size=$(/usr/bin/stat -f '%z' "$path" 2>/dev/null || true)
        case "$size" in
            ''|*[!0-9]*) echo MODEL_RUNTIME_IOS14_EARLY_LOG_UNREADABLE ;;
            *)
                if [ "$size" -le 65536 ]; then
                    /bin/cat "$path"
                else
                    printf 'MODEL_RUNTIME_IOS14_EARLY_LOG_TOO_LARGE:%s\n' "$size"
                fi
                ;;
        esac
    else
        echo MODEL_RUNTIME_IOS14_EARLY_LOG_MISSING
    fi
    echo MODEL_RUNTIME_IOS14_EARLY_LOG_END
}

show_system_version_plist() {
    path=/mnt1/System/Library/CoreServices/SystemVersion.plist
    echo MODEL_RUNTIME_SYSTEM_VERSION_PLIST_BEGIN
    if [ -f "$path" ] && [ ! -L "$path" ]; then
        size=$(/usr/bin/stat -f '%z' "$path" 2>/dev/null || true)
        case "$size" in
            ''|*[!0-9]*)
                echo MODEL_RUNTIME_SYSTEM_VERSION_PLIST_UNREADABLE
                rc=1
                ;;
            *)
                if [ "$size" -le 65536 ]; then
                    /bin/cat "$path"
                    rc=$?
                else
                    printf 'MODEL_RUNTIME_SYSTEM_VERSION_PLIST_TOO_LARGE:%s\n' "$size"
                    rc=1
                fi
                ;;
        esac
    else
        echo MODEL_RUNTIME_SYSTEM_VERSION_PLIST_MISSING
        rc=1
    fi
    echo MODEL_RUNTIME_SYSTEM_VERSION_PLIST_END
    printf 'MODEL_RUNTIME_SYSTEM_VERSION_PLIST_EXIT:%s\n' "$rc"
    # Version display is diagnostic only.  A readable System mount must not be
    # turned into a failed mount merely because this metadata is unavailable.
    return 0
}

# A legacy APFS layout has System/Data plus auxiliary volumes such as
# Baseband Data and Hardware, but no Preboot/xART pair.  The older A12
# workflow that successfully mounted this layout initialized the installed
# SEP after System was available, before asking APFS to unwrap Data.  Do not
# apply this to the newer Preboot/xART layout.
load_legacy_installed_sep() {
    sep=/mnt1/usr/standalone/firmware/sep-firmware.img4
    [ -x /usr/libexec/seputil ] || { echo MODEL_RUNTIME_LEGACY_SEPUTIL_MISSING; return 36; }
    [ -f "$sep" ] && [ ! -L "$sep" ] || { echo MODEL_RUNTIME_LEGACY_SEP_MISSING; return 37; }
    echo MODEL_RUNTIME_LEGACY_SEP_LOAD_BEGIN
    /usr/libexec/seputil --load "$sep" 2>&1
    rc=$?
    printf 'MODEL_RUNTIME_LEGACY_SEP_LOAD_EXIT:%s\n' "$rc"
    [ "$rc" = 0 ] || return "$rc"
    # Keep the wait bounded and local to the legacy sequence.  A later APFS
    # request remains independently bounded by data_readonly_mount().
    /bin/sleep 5
    echo MODEL_RUNTIME_LEGACY_SEP_LOAD_END
}

echo MODEL_RUNTIME_MOUNT_BEGIN
mount_ro "$system" /mnt1 System
rc=$?
printf 'MODEL_RUNTIME_RO:System:%s\n' "$rc"
[ "$rc" = 0 ] || exit "$rc"
show_system_version_plist
if [ -n "$preboot" ]; then
    mount_ro "$preboot" /mnt6 Preboot
    rc=$?
    printf 'MODEL_RUNTIME_RO:Preboot:%s\n' "$rc"
    [ "$rc" = 0 ] || exit "$rc"
    mount_auxiliary_visible "$xart" /mnt7 xART
    rc=$?
    printf 'MODEL_RUNTIME_AUX:xART:%s\n' "$rc"
    [ "$rc" = 0 ] || exit "$rc"
    show_ios14_early_unlock_log
    early_log=$(/bin/cat /mnt7/.a12-ios14-early.log 2>/dev/null || true)
    if printf '%s\n' "$early_log" | /usr/bin/grep -q '^A12RD_EARLY_FAILURE:'; then
        echo MODEL_RUNTIME_IOS14_EARLY_UNLOCK_FAILED
        # The active Preboot SEP must not be loaded again after SSH started.
        # Its exact early-stage failure is already visible above.
        exit 43
    fi
    data_mount_mode=ios14
else
    load_legacy_installed_sep
    rc=$?
    printf 'MODEL_RUNTIME_LEGACY_SEP_PREPARE:%s\n' "$rc"
    [ "$rc" = 0 ] || exit "$rc"
    data_mount_mode=legacy
fi
data_readwrite_mount "$data" "$data_mount_mode"
rc=$?
printf 'MODEL_RUNTIME_RW:Data:%s\n' "$rc"
[ "$rc" = 0 ] || exit "$rc"
echo MODEL_RUNTIME_MOUNTS_BEGIN
/sbin/mount
echo MODEL_RUNTIME_MOUNTS_END
echo MODEL_RUNTIME_MOUNT_END
'''.lstrip()


ERASE_SCRIPT = r'''
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
LC_ALL=C
export LC_ALL
expected_machine=$1
action=${2:-}
confirmation=${3:-}
[ "$#" -ge 2 ] || exit 90
[ "$(/usr/bin/id -u)" = 0 ] && [ "$(/usr/bin/uname -m)" = "$expected_machine" ] || exit 91
mounts=$(/sbin/mount) || exit 92
printf '%s\n' "$mounts" | /usr/bin/grep -q '^root_device on / (hfs,' || {
    echo MODEL_RUNTIME_ERASE_NOT_RAMDISK
    exit 93
}
[ -x /usr/sbin/nvram ] || { echo MODEL_RUNTIME_ERASE_NVRAM_MISSING; exit 94; }

read_flag() {
    echo MODEL_RUNTIME_ERASE_NVRAM_BEGIN
    value=$(/usr/sbin/nvram oblit-inprogress 2>&1)
    read_code=$?
    printf '%s\n' "$value"
    echo MODEL_RUNTIME_ERASE_NVRAM_END
    printf 'MODEL_RUNTIME_ERASE_READ_EXIT:%s\n' "$read_code"
    [ "$read_code" = 0 ] || return 1
    printf '%s\n' "$value" | /usr/bin/awk '
        $1 == "oblit-inprogress" && NF == 2 && ($2 == "5" || $2 == "0x5" || $2 == "0x00000005") { found=1 }
        END { exit !found }' || return 1
    echo MODEL_RUNTIME_ERASE_FLAG_5
}

case "$action" in
    query)
        read_flag || true
        echo MODEL_RUNTIME_ERASE_QUERY_END
        ;;
    arm)
        [ "$#" = 3 ] && [ "$confirmation" = ERASE ] || {
            echo MODEL_RUNTIME_ERASE_CONFIRMATION_MISSING
            exit 95
        }
        /bin/sync || exit 96
        echo MODEL_RUNTIME_ERASE_WRITE_REQUESTED
        /usr/sbin/nvram oblit-inprogress=5
        write_code=$?
        printf 'MODEL_RUNTIME_ERASE_WRITE_EXIT:%s\n' "$write_code"
        [ "$write_code" = 0 ] || exit 97
        read_flag || { echo MODEL_RUNTIME_ERASE_READBACK_UNCONFIRMED; exit 98; }
        echo MODEL_RUNTIME_ERASE_ARMED_REBOOT_REQUIRED
        ;;
    *) exit 99 ;;
esac
'''.lstrip()


class SSHSession:
    def __init__(self, assets, run_dir):
        self.assets, self.run_dir = assets, run_dir
        self.proxy, self.proxy_log = None, None

    def __enter__(self):
        serial = one_usb_serial()
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            self.port = probe.getsockname()[1]
        self.proxy_log = (self.run_dir / 'iproxy.log').open('wb')
        self.proxy = subprocess.Popen([str(self.assets / 'tools' / 'iproxy'), '-l', '-s', '127.0.0.1',
                                       '-u', serial, '{}:22'.format(self.port)],
                                      stdout=self.proxy_log, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            require(self.proxy.poll() is None, 'iproxy 已退出；见 iproxy.log')
            try:
                with socket.create_connection(('127.0.0.1', self.port), timeout=2) as sock:
                    banner = sock.recv(128)
                if banner.startswith(b'SSH-'):
                    break
            except OSError:
                time.sleep(1)
        else:
            raise Stop('没有收到 SSH 服务；没有发送挂载命令')
        known_hosts = self.run_dir / 'known_hosts'
        self.ssh = [str(self.assets / 'tools' / 'sshpass'), '-e', '/usr/bin/ssh', '-F', '/dev/null', '-T',
                    '-o', 'ConnectTimeout=10', '-o', 'ConnectionAttempts=1',
                    '-o', 'NumberOfPasswordPrompts=1', '-o', 'PreferredAuthentications=password',
                    '-o', 'PubkeyAuthentication=no', '-o', 'HostKeyAlgorithms=+ssh-rsa',
                    '-o', 'StrictHostKeyChecking=accept-new', '-o', 'UserKnownHostsFile={}'.format(known_hosts),
                    '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'LogLevel=ERROR',
                    '-p', str(self.port), 'root@127.0.0.1']
        return self

    def __exit__(self, *_args):
        self.close()

    def close(self):
        if self.proxy is not None and self.proxy.poll() is None:
            self.proxy.terminate()
            try:
                self.proxy.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proxy.kill()
                self.proxy.wait(timeout=5)
        if self.proxy_log is not None:
            self.proxy_log.close()

    def run(self, label, script, args=(), timeout=60, accepted_codes=(0,), return_code=False):
        remote = shlex.join(['/bin/sh', '-s', '--', *args])
        environment = dict(os.environ, SSHPASS='alpine')
        try:
            code, output = command(self.ssh + [remote], timeout=timeout,
                                   input_bytes=script.encode('utf-8'), env=environment, check=False)
        except subprocess.TimeoutExpired as error:
            output = (error.stdout or b'').decode('utf-8', errors='replace')
            code = 124
        (self.run_dir / label).write_text(output, encoding='utf-8')
        if not return_code:
            require(code in accepted_codes, 'SSH 操作失败（{}）；见 {}'.format(code, label))
            return output
        return code, output


def section(output, begin, end):
    lines = output.splitlines()
    require(lines.count(begin) == 1 and lines.count(end) == 1 and lines.index(begin) < lines.index(end),
            '远程诊断标记不完整')
    return '\n'.join(lines[lines.index(begin) + 1:lines.index(end)])


def parse_mounted_system_version(output):
    """Return the installed SystemVersion metadata emitted after /mnt1 mounts.

    This is deliberately observational.  In particular, it never compares the
    installed version with the selected Ramdisk and therefore cannot block an
    iOS 12 System/Data mount solely because those versions differ.
    """
    record = {
        'path': '/mnt1/System/Library/CoreServices/SystemVersion.plist',
        'available': False,
    }
    try:
        raw = section(output, 'MODEL_RUNTIME_SYSTEM_VERSION_PLIST_BEGIN',
                      'MODEL_RUNTIME_SYSTEM_VERSION_PLIST_END').strip()
    except Stop:
        record['error'] = 'mount_output_did_not_reach_system_version'
        return record, None
    if not raw or raw.startswith('MODEL_RUNTIME_SYSTEM_VERSION_PLIST_'):
        record['error'] = raw or 'empty_system_version_plist'
        return record, None
    try:
        value = plistlib.loads(raw.encode('utf-8'))
    except (ValueError, plistlib.InvalidFileException, UnicodeEncodeError) as error:
        record['error'] = 'plist_parse_failed:{}'.format(type(error).__name__)
        return record, raw
    if not isinstance(value, dict):
        record['error'] = 'plist_root_is_not_dictionary'
        return record, raw
    record.update(
        available=True,
        product_name=value.get('ProductName'),
        product_version=value.get('ProductVersion'),
        product_build=value.get('ProductBuildVersion'),
    )
    return record, raw


def print_mounted_system_version(record, raw):
    if not record.get('available'):
        print('System 已挂载，但未能读取 SystemVersion.plist：{}'.format(
            record.get('error', 'unknown')), flush=True)
        return
    print('已安装系统的 SystemVersion.plist：', flush=True)
    print(raw, flush=True)


def verify_ssh(output, profile, _expected=None):
    lines = output.splitlines()
    require('MODEL_RUNTIME_UID:0' in lines and
            'MODEL_RUNTIME_MACHINE:{}'.format(profile['device']) in lines,
            'SSH Ramdisk 的身份与所选机型不符')
    # The selected boot chain is validated when it is built/imported. Runtime
    # mount work deliberately checks only root and hardware identity. The
    # installed version is shown exactly once from SystemVersion.plist after
    # System mounts; it is never compared with the selected chain.
    return {'root': True, 'machine': profile['device']}


def parse_roles(output):
    require('MODEL_RUNTIME_PROBE_END' in output.splitlines(), 'APFS 探测未完整结束')
    require('MODEL_RUNTIME_NO_APFS_CHILDREN' not in output.splitlines(),
            'APFS 子卷没有出现；这不是挂载成功')
    roles = {}
    for device in re.findall(r'^MODEL_RUNTIME_VOLUME_BEGIN:(/dev/disk0s1s\d+)$', output, re.MULTILINE):
        values = re.findall(r'^MODEL_RUNTIME_VOLUME_END:' + re.escape(device) + r':(-?\d+)$', output, re.MULTILINE)
        require(len(values) == 1, 'APFS 卷探测不完整')
        name = section(output, 'MODEL_RUNTIME_VOLUME_BEGIN:' + device,
                       'MODEL_RUNTIME_VOLUME_END:' + device + ':' + values[0]).strip()
        if name in ('System', 'Data', 'Preboot', 'xART'):
            require(name not in roles, '发现重复的 {} APFS 卷'.format(name))
            roles[name] = device
    require(set(roles).issuperset({'System', 'Data'}),
            '未能识别 System / Data')
    modern_roles = {'Preboot', 'xART'}
    present_modern_roles = set(roles) & modern_roles
    require(present_modern_roles in (set(), modern_roles),
            'APFS 辅助卷布局不完整')
    if present_modern_roles:
        require(set(roles) == {'System', 'Data', 'Preboot', 'xART'},
                '未能完整识别 System / Data / Preboot / xART')
    return roles


def persist_boot_progress(root, run_dir, result, recovery):
    """Persist a self-contained boot report even if the host is interrupted.

    A device can drop USB immediately after bootx.  Saving the transfer trace
    at that exact boundary lets the next diagnosis distinguish an interrupted
    wait from a chain that never reached kernel handoff.
    """
    if recovery is not None:
        write_json(run_dir / 'boot-transfer.json', recovery.transfers)
        result['transfer_trace'] = 'boot-transfer.json'
    write_json(run_dir / 'result.json', result)
    state_set(root, 'last-run', run_dir)


def boot_action(root, assets, key):
    profile = profile_for(key)
    chain, expected = load_selected(root, profile)
    run_dir = make_run(root, 'boot')
    result = {
        'profile': key, 'phone_boot_started': False, 'status': 'preflight',
        # Keep the next failure report self-contained: it proves which
        # non-persistent boot-chain variants were actually selected without
        # recording an ECID or any other device-specific identifier.
        'bootchain_validation': {
            'boot_protocol': expected.get('boot_protocol'),
            'firmware_order': list(expected.get('firmware_components', ())),
        },
    }
    recovery = None
    try:
        ensure_macos()
        recovery = Recovery(assets, profile, run_dir)
        info = recovery.query()
        check_identity(info, profile, 'DFU')
        write_json(run_dir / 'dfu-identity.json', info)
        usb, device = open_target(assets, profile)
        try:
            result['phone_boot_started'] = True
            result['boot_requests'] = send_iboot(device, (chain / 'iBoot.patched.bin').read_bytes(),
                                                  expected['iboot_size'])
            result['status'] = 'iboot_sent_waiting_for_recovery'
        finally:
            usb.util.dispose_resources(device)
        recovery.wait_recovery()
        result['status'] = 'recovery_verified_sending_chain'
        result['bootx_usb_acknowledged'] = send_chain(recovery, chain, profile, expected)
        result['status'] = 'bootx_accepted_waiting_for_ssh'
        persist_boot_progress(root, run_dir, result, recovery)
        deadline = time.monotonic() + 180
        last_wait_message = None
        bootx_started = time.monotonic()
        # iOS 12's established ramdisk-first chain goes straight to SSH.  Its
        # USB re-enumeration is expected and no longer needs to be polled or
        # reported.  The newer iOS 13/14 path retains handoff diagnostics,
        # because a missing SSH service there can otherwise hide a kernel reset.
        post_boot_diagnostics = should_observe_post_boot_usb(expected)
        next_usb_observation = bootx_started if post_boot_diagnostics else None
        observations = []
        if not post_boot_diagnostics:
            result['post_boot_usb_diagnostic'] = 'skipped_for_ios12_direct_ssh'
            print('iOS 12：跳过启动后 USB 诊断，直接等待 SSH。', flush=True)
        while time.monotonic() < deadline:
            now = time.monotonic()
            if post_boot_diagnostics and now >= next_usb_observation:
                observation = observe_post_boot_usb(recovery, now - bootx_started)
                observations.append(observation)
                result['post_boot_usb'] = observations
                write_json(run_dir / 'post-boot-usb.json', observations)
                mode = observation.get('irecovery', {}).get('MODE',
                                                            observation.get('irecovery', {}).get('mode',
                                                                            'unknown'))
                print('启动后 USB 诊断：irecovery={}，usbmux={}。'.format(
                    mode, observation.get('usbmux_device_count', 'unavailable')), flush=True)
                persist_boot_progress(root, run_dir, result, recovery)
                next_usb_observation = now + 12
            try:
                with SSHSession(assets, run_dir) as session:
                    identity = session.run('ssh-identity.log', IDENTITY_SCRIPT, timeout=12)
                    result['running'] = verify_ssh(identity, profile, expected)
                    result['status'] = 'ssh_verified'
                    break
            except Stop as error:
                message = str(error)
                result['last_ssh_wait_error'] = message
                if message != last_wait_message:
                    print('等待 SSH：' + message, flush=True)
                    last_wait_message = message
                time.sleep(3)
        else:
            raise Stop('内核启动后没有确认 SSH；没有重发 bootx')
    except Exception as error:
        result.update(status='stopped', error='{}: {}'.format(type(error).__name__, error))
        raise
    finally:
        persist_boot_progress(root, run_dir, result, recovery)
        print('结果目录：{}'.format(run_dir), flush=True)


def mount_action(root, assets, key):
    profile = profile_for(key)
    _chain, expected = load_selected(root, profile)
    run_dir = make_run(root, 'mount')
    result = {'profile': key, 'status': 'starting', 'writes_requested': True}
    try:
        ensure_macos()
        with SSHSession(assets, run_dir) as session:
            probe = session.run('probe.log', PROBE_SCRIPT, timeout=130)
            verify_ssh(probe, profile, expected)
            roles = parse_roles(probe)
            result['roles'] = roles
            mount_args = [profile['device'], roles['System'], roles['Data']]
            if 'Preboot' in roles:
                mount_args.extend((roles['Preboot'], roles['xART']))
            code, output = session.run('mount-system-ro-data-rw.log', MOUNT_SYSTEM_RO_DATA_RW_SCRIPT,
                                       tuple(mount_args), timeout=45,
                                       return_code=True)
            installed, raw_plist = parse_mounted_system_version(output)
            result['installed_system_version'] = installed
            # Print this before evaluating later volume failures.  Thus a
            # successful System mount still shows its actual plist even when
            # Preboot, xART, or Data subsequently fails/times out.
            print_mounted_system_version(installed, raw_plist)
            require(code == 0, 'SystemVersion.plist 已尝试显示；后续 APFS 挂载失败（{}）；见 mount-system-ro-data-rw.log'.format(code))
            require('MODEL_RUNTIME_DATA_RW_MOUNT_CONFIRMED' in output.splitlines(),
                    'Data 没有完成读写挂载确认')
            mounts = section(output, 'MODEL_RUNTIME_MOUNTS_BEGIN', 'MODEL_RUNTIME_MOUNTS_END')
            result['mounts'] = mounts
            result.update(status='system_readonly_data_readwrite_mounted',
                          automatic_file_mutation=False)
            if 'Preboot' in roles:
                print('System / Preboot 保持只读；xART 为 Gigalocker 会话保留原有状态；Data 已读写挂载。未自动创建、移动或删除文件。', flush=True)
            else:
                print('旧式 APFS 布局：System 保持只读；Data 已读写挂载。未自动创建、移动或删除文件。', flush=True)
    except Exception as error:
        result.update(status='stopped', error='{}: {}'.format(type(error).__name__, error))
        raise
    finally:
        write_json(run_dir / 'result.json', result)
        state_set(root, 'last-run', run_dir)
        print('结果目录：{}'.format(run_dir), flush=True)


def ssh_action(root, assets, key):
    profile = profile_for(key)
    _chain, expected = load_selected(root, profile)
    run_dir = make_run(root, 'ssh')
    try:
        ensure_macos()
        with SSHSession(assets, run_dir) as session:
            identity = session.run('ssh-identity.log', IDENTITY_SCRIPT, timeout=35)
            verify_ssh(identity, profile, expected)
            ensure_ssh_forward(root, assets, run_dir)
            print('SSH 身份已核对。输入 exit 返回菜单。', flush=True)
            environment = dict(os.environ, SSHPASS='alpine')
            subprocess.run(session.ssh, env=environment, check=False)
    finally:
        state_set(root, 'last-run', run_dir)
        print('结果目录：{}'.format(run_dir), flush=True)


def diagnose_action(root, assets, key):
    profile = profile_for(key)
    run_dir = make_run(root, 'diagnose')
    result = {'profile': key}
    try:
        ensure_macos()
        recovery = Recovery(assets, profile, run_dir)
        info = recovery.query()
        result['irecovery'] = info
        try:
            result['usbmuxd'] = usbmux_devices()
        except Exception as error:
            result['usbmuxd_error'] = '{}: {}'.format(type(error).__name__, error)
        result['status'] = 'diagnostic_collected'
    finally:
        write_json(run_dir / 'result.json', result)
        state_set(root, 'last-run', run_dir)
        print('结果目录：{}'.format(run_dir), flush=True)


def import_action(root, key, source):
    profile = profile_for(key)
    source = resolve_chain(source)
    expected = expected_for(profile)
    try:
        metadata.bind(source, expected, confirm_experimental=True)
    except metadata.MetadataError as error:
        raise Stop('导入的启动文件不属于所选机型：{}'.format(error)) from error
    state_set(root, 'last-build', source)
    print('已选用启动文件：{}'.format(source), flush=True)


def reboot_action(root, assets, key):
    profile = profile_for(key)
    _chain, expected = load_selected(root, profile)
    run_dir = make_run(root, 'reboot')
    try:
        ensure_macos()
        with SSHSession(assets, run_dir) as session:
            identity = session.run('ssh-identity.log', IDENTITY_SCRIPT, timeout=35)
            verify_ssh(identity, profile, expected)
            # The correctly sent reboot normally drops SSH before OpenSSH can
            # return success.  Identity was verified above, so code 255 is
            # accepted only for this final one-way command.
            session.run('reboot.log', 'exec /sbin/reboot\n', timeout=15,
                        accepted_codes=(0, 255))
            print('已发送 Ramdisk 重启命令。', flush=True)
    finally:
        state_set(root, 'last-run', run_dir)
        print('结果目录：{}'.format(run_dir), flush=True)


def erase_action(root, assets, key, confirmation):
    """Arm the old, explicit next-reboot erase flag on a verified Ramdisk."""
    profile = profile_for(key)
    _chain, expected = load_selected(root, profile)
    run_dir = make_run(root, 'erase')
    result = {
        'profile': key, 'status': 'starting', 'user_confirmed': False,
        'erase_flag_write_may_have_started': False, 'erase_flag_verified': False,
    }
    try:
        ensure_macos()
        with SSHSession(assets, run_dir) as session:
            identity = session.run('ssh-identity.log', IDENTITY_SCRIPT, timeout=35)
            verify_ssh(identity, profile, expected)
            query = session.run('erase-query.log', ERASE_SCRIPT,
                                (profile['device'], 'query'), timeout=20)
            query_lines = query.splitlines()
            require('MODEL_RUNTIME_ERASE_QUERY_END' in query_lines,
                    '抹除标志查询未完整返回；未发送写入指令')
            if 'MODEL_RUNTIME_ERASE_FLAG_5' in query_lines:
                result.update(status='already_armed', erase_flag_verified=True)
                print('手机已经设置抹除标志；没有重复写入。下一次重启将清空内容与设置。', flush=True)
                return
            require(confirmation == 'ERASE',
                    '抹除操作需要在菜单中明确输入 ERASE；未发送写入指令')
            result.update(user_confirmed=True, status='erase_flag_write_requested',
                          erase_flag_write_may_have_started=True)
            reply = session.run('erase-arm.log', ERASE_SCRIPT,
                                (profile['device'], 'arm', 'ERASE'), timeout=25)
            lines = reply.splitlines()
            require('MODEL_RUNTIME_ERASE_WRITE_EXIT:0' in lines and
                    'MODEL_RUNTIME_ERASE_FLAG_5' in lines and
                    'MODEL_RUNTIME_ERASE_ARMED_REBOOT_REQUIRED' in lines,
                    '抹除标志未完整确认；它可能已经写入，请保留日志，暂勿重复操作')
            result.update(status='armed_reboot_required', erase_flag_verified=True)
            print('已写入并读回抹除标志。尚未重启；选择 B 或其他方式重启后才会清空手机。',
                  flush=True)
    except Exception as error:
        result.update(status='stopped', error='{}: {}'.format(type(error).__name__, error))
        raise
    finally:
        write_json(run_dir / 'result.json', result)
        state_set(root, 'last-run', run_dir)
        print('结果目录：{}'.format(run_dir), flush=True)


def status_action(root, _assets, key):
    profile = profile_for(key)
    print(describe(key))
    print('可制作的大版本：iOS {}'.format(' / '.join(fw.supported_majors(profile))))
    labels = {
        'active': '已启用',
        'experimental': '实验性首轮实机验证',
    }
    print('状态：{}。'.format(labels.get(profile.get('ramdisk_status'), '未知')))
    try:
        chain, _expected = load_selected(root, profile)
        print('当前启动文件：{}'.format(chain))
    except Stop:
        print('当前启动文件：尚未制作或导入')


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('--profile', required=True, choices=sorted(MODEL_NAMES))
    parser.add_argument('--root', required=True, type=Path)
    parser.add_argument('--assets-root', required=True, type=Path)
    parser.add_argument('action', choices=('boot', 'mount', 'ssh', 'diagnose', 'import', 'reboot', 'erase', 'status'))
    parser.add_argument('source', nargs='?')
    args = parser.parse_args(argv)
    root, assets = args.root.resolve(), args.assets_root.resolve()
    require(assets.is_dir(), '共享工具资源目录不存在')
    root.mkdir(parents=True, exist_ok=True)
    try:
        if args.action in ('boot', 'mount', 'ssh', 'diagnose', 'reboot', 'erase'):
            ensure_macos()
            prepare_runtime_tools(assets)
        if args.action == 'boot': boot_action(root, assets, args.profile)
        elif args.action == 'mount': mount_action(root, assets, args.profile)
        elif args.action == 'ssh': ssh_action(root, assets, args.profile)
        elif args.action == 'diagnose': diagnose_action(root, assets, args.profile)
        elif args.action == 'reboot': reboot_action(root, assets, args.profile)
        elif args.action == 'erase': erase_action(root, assets, args.profile, args.source)
        elif args.action == 'status': status_action(root, assets, args.profile)
        else:
            require(args.source, '导入时需要提供启动文件路径')
            import_action(root, args.profile, args.source)
        return 0
    except KeyboardInterrupt:
        print('已中断；请先检查最近结果目录。', file=sys.stderr)
        return 130
    except (Stop, OSError, ValueError, KeyError, metadata.MetadataError) as error:
        print('操作未完成：{}'.format(error), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
