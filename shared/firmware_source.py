#!/usr/bin/env python3
"""Select an A12-family Restore IPSW and fetch its components by HTTP range.

No ECID or device-derived value is included in network requests.  This module
only prepares inputs; it does not communicate with a phone or start a restore.
"""
from __future__ import annotations

import argparse
import io
import json
import os
from pathlib import Path, PurePosixPath
import plistlib
import re
import shutil
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

API_URL = 'https://api.ipsw.me/v4/device/{}?type=ipsw'
KEY_URL = 'https://gist.githubusercontent.com/NyanSatan/bd101483ff162d3fa24a8f8d3dbd4a68/raw'
USER_AGENT = 'A12-Ramdisk-Firmware-Selector/1.0'
APPLE_HOSTS = {'updates.cdn-apple.com', 'updates-http.cdn-apple.com'}
IOS_MAJORS = ('12', '13', '14')
EXCLUDED_VERSIONS = frozenset(('14.8.1',))
PROFILES = {
    'xr': {'device': 'iPhone11,8', 'board': 'n841ap', 'bdid': 0x0c,
           'ibec': 'iBEC.n841.RELEASE.im4p', 'cpid': 0x8020,
           'im4m': 'IM4M_0x8020', 'ramdisk_status': 'active',
           'ios_majors': IOS_MAJORS},
    'xsmax': {'device': 'iPhone11,6', 'board': 'd331pap', 'bdid': 0x1a,
              'ibec': 'iBEC.d331p.RELEASE.im4p', 'cpid': 0x8020,
              'im4m': 'IM4M_0x8020', 'ramdisk_status': 'active',
              'ios_majors': IOS_MAJORS},
    'xs': {'device': 'iPhone11,2', 'board': 'd321ap', 'bdid': 0x0e,
           'ibec': 'iBEC.d321.RELEASE.im4p', 'cpid': 0x8020,
           'im4m': 'IM4M_0x8020', 'ramdisk_status': 'active',
           'ios_majors': IOS_MAJORS},

    # The second XS Max board and the T8020 iPad profiles use the bundled
    # ticket path. They remain experimental until each exact board completes a
    # real SSH/System/Data run; the profile table itself is not a success claim.
    'xsmax114': {'device': 'iPhone11,4', 'board': 'd331ap', 'bdid': 0x0a,
                 'ibec': 'iBEC.d331.RELEASE.im4p', 'cpid': 0x8020,
                 'im4m': 'IM4M_0x8020', 'ramdisk_status': 'experimental',
                 'ios_majors': IOS_MAJORS},
    'ipadmini5wifi': {'device': 'iPad11,1', 'board': 'j210ap', 'bdid': 0x14,
                      'ibec': 'iBEC.j210.RELEASE.im4p', 'cpid': 0x8020,
                      'im4m': 'IM4M_0x8020', 'ramdisk_status': 'experimental',
                      'ios_majors': IOS_MAJORS},
    'ipadmini5cellular': {'device': 'iPad11,2', 'board': 'j211ap', 'bdid': 0x16,
                          'ibec': 'iBEC.j210.RELEASE.im4p', 'cpid': 0x8020,
                          'im4m': 'IM4M_0x8020', 'ramdisk_status': 'experimental',
                          'ios_majors': IOS_MAJORS},
    'ipadair3wifi': {'device': 'iPad11,3', 'board': 'j217ap', 'bdid': 0x1c,
                     'ibec': 'iBEC.j217.RELEASE.im4p', 'cpid': 0x8020,
                     'im4m': 'IM4M_0x8020', 'ramdisk_status': 'experimental',
                     'ios_majors': IOS_MAJORS},
    'ipadair3cellular': {'device': 'iPad11,4', 'board': 'j218ap', 'bdid': 0x1e,
                         'ibec': 'iBEC.j217.RELEASE.im4p', 'cpid': 0x8020,
                         'im4m': 'IM4M_0x8020', 'ramdisk_status': 'experimental',
                         'ios_majors': IOS_MAJORS},
    'ipad8wifi': {'device': 'iPad11,6', 'board': 'j171aap', 'bdid': 0x24,
                  'ibec': 'iBEC.ipad11b.RELEASE.im4p', 'cpid': 0x8020,
                  'im4m': 'IM4M_0x8020', 'ramdisk_status': 'experimental',
                  'ios_majors': ('14',)},
    'ipad8cellular': {'device': 'iPad11,7', 'board': 'j172aap', 'bdid': 0x26,
                      'ibec': 'iBEC.ipad11b.RELEASE.im4p', 'cpid': 0x8020,
                      'im4m': 'IM4M_0x8020', 'ramdisk_status': 'experimental',
                      'ios_majors': ('14',)},

}
# RestoreSEP is deliberately included with the boot materials.  On iOS 14 the
# base NAND device can appear without its APFS child volumes when the restore
# SEP payload was not staged before bootx.  It is the same board-specific
# Apple component described by the selected BuildManifest, preserved with its
# native sepi type and registered through rsepfirmware later by
# build_online.py.  WCHFirmwareUpdater is also marked
# IsLoadedByiBoot in A12 restore manifests; unlike the other iBoot firmware
# payloads it is a secondary firmware payload, so it must not be omitted.
REQUIRED_COMPONENTS = ('iBEC', 'DeviceTree', 'KernelCache', 'RestoreRamDisk',
                       'RestoreTrustCache', 'RestoreSEP')
# Peripheral firmware differs slightly across A12 iPhone/iPad manifests.
# WCHFirmwareUpdater, for example, is present on the phones but not guaranteed
# on an iPad.  Record every component actually present instead of inventing a
# phone-only requirement for all boards.
OPTIONAL_COMPONENTS = ('AOP', 'ANE', 'AVE', 'ISP', 'GFX', 'SIO',
                       'WCHFirmwareUpdater')
COMPONENTS = REQUIRED_COMPONENTS + OPTIONAL_COMPONENTS
VERSION = re.compile(r'^\d+\.\d+(?:\.\d+)?$')
BUILD = re.compile(r'^[0-9A-Za-z]+$')
KEY_HEX = re.compile(r'^[0-9a-fA-F]{96}$')

CA_BUNDLE = Path(__file__).resolve().parent / 'certificates' / 'cacert.pem'
_extra_ca_context = None
_use_extra_ca = False


class FirmwareError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise FirmwareError(message)


def supported_majors(profile):
    """Return the deliberately narrow iOS major choices for a phone profile."""
    majors = profile.get('ios_majors', IOS_MAJORS)
    require(isinstance(majors, (tuple, list)) and majors,
            '机型没有有效的 iOS 大版本范围')
    majors = tuple(majors)
    require(all(isinstance(major, str) and major in IOS_MAJORS for major in majors) and
            len(set(majors)) == len(majors), '机型的 iOS 大版本范围无效')
    return majors


def ramdisk_build_enabled(profile):
    """Return whether this profile has an implemented build/boot path."""
    return profile.get('ramdisk_status', 'active') in ('active', 'experimental')


def components_for_profile(profile):
    """Return the possible manifest components for an A12-family profile."""
    require(profile.get('cpid') == 0x8020, '机型不是 A12')
    return COMPONENTS


def checked_url(url, hosts, allow_apple_http=False):
    parsed = urllib.parse.urlsplit(url)
    valid_https = parsed.scheme == 'https' and parsed.port in (None, 443)
    valid_http = (allow_apple_http and parsed.scheme == 'http' and
                  parsed.hostname == 'updates-http.cdn-apple.com' and parsed.port in (None, 80))
    require((valid_https or valid_http) and parsed.hostname in hosts,
            '拒绝访问非预期的网络地址：{}'.format(parsed.hostname or '(empty)'))
    require(not parsed.username and not parsed.password,
            '网络地址包含不支持的凭据或端口')
    return url


class RestrictedRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, hosts, allow_apple_http=False):
        self.hosts = hosts
        self.allow_apple_http = allow_apple_http
        super().__init__()

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        checked_url(newurl, self.hosts, self.allow_apple_http)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def is_certificate_error(error):
    """urllib normally wraps the actual SSL exception in URLError.reason."""
    seen = set()
    while error is not None and id(error) not in seen:
        seen.add(id(error))
        if isinstance(error, ssl.SSLCertVerificationError):
            return True
        if 'CERTIFICATE_VERIFY_FAILED' in str(error):
            return True
        error = getattr(error, 'reason', None) or getattr(error, '__cause__', None)
    return False


def extra_ca_context():
    global _extra_ca_context
    if _extra_ca_context is None:
        require(CA_BUNDLE.is_file(), '工具附带的 CA 证书文件缺失：{}'.format(CA_BUNDLE))
        try:
            context = ssl.create_default_context()
            context.load_verify_locations(cafile=str(CA_BUNDLE))
        except (OSError, ssl.SSLError) as exc:
            raise FirmwareError('无法加载工具附带的 CA 证书：{}'.format(exc)) from exc
        require(context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname,
                'TLS 证书或主机名验证未启用')
        _extra_ca_context = context
    return _extra_ca_context


def open_url(url, hosts, headers=None):
    global _use_extra_ca
    parsed = urllib.parse.urlsplit(url)
    allow_http = parsed.scheme == 'http' and parsed.hostname == 'updates-http.cdn-apple.com'
    checked_url(url, hosts, allow_http)
    request = urllib.request.Request(url, headers={
        'User-Agent': USER_AGENT, 'Accept-Encoding': 'identity', **(headers or {})})
    use_extra = parsed.scheme == 'https' and _use_extra_ca

    def new_opener():
        handlers = [RestrictedRedirect(hosts, allow_http)]
        if use_extra:
            handlers.append(urllib.request.HTTPSHandler(context=extra_ca_context()))
        return urllib.request.build_opener(*handlers)

    opener = new_opener()
    last_error = None
    attempt = 0
    while attempt < 3:
        try:
            response = opener.open(request, timeout=45)
            if use_extra:
                _use_extra_ca = True
            return response
        except (urllib.error.URLError, OSError) as exc:
            last_error = exc
            if parsed.scheme == 'https' and is_certificate_error(exc):
                if not use_extra:
                    print('默认 CA 证书验证失败，尝试工具附带的公开 CA；仍会验证证书和主机名。', flush=True)
                    use_extra = True
                    opener = new_opener()
                    continue
                break
            if isinstance(exc, urllib.error.HTTPError) and exc.code < 500 and exc.code != 429:
                break
            attempt += 1
            if attempt < 3:
                time.sleep(attempt)
    message = '联网失败（{}）：{}'.format(parsed.hostname, last_error)
    if is_certificate_error(last_error) and use_extra:
        message += '\n默认及随附 CA 均未通过验证；请检查系统时间、代理证书，或运行工具包中的网络诊断。'
    raise FirmwareError(message) from last_error


def get_json(url, hosts, limit=8 * 1024 * 1024):
    with open_url(url, hosts) as response:
        require(response.status == 200, '服务器未正常返回数据')
        body = response.read(limit + 1)
    require(len(body) <= limit, '网络数据过大，已停止')
    try:
        return json.loads(body)
    except (ValueError, UnicodeError) as exc:
        raise FirmwareError('服务器返回的数据不是有效 JSON') from exc


def apple_url(url):
    # The HTTP-only Apple CDN is allowed only after the interactive warning.
    return checked_url(url, APPLE_HOSTS, allow_apple_http=True)


def catalog_entries(data, profile):
    """Return safe Restore IPSWs from one IPSW.me catalog response."""
    require(data.get('identifier') == profile['device'], '固件目录返回的机型不符')
    entries = []
    for item in data.get('firmwares', []):
        v = item.get('version')
        b, url = item.get('buildid'), item.get('url')
        if (not isinstance(v, str) or not VERSION.fullmatch(v) or
                v in EXCLUDED_VERSIONS or
                v.split('.')[0] not in supported_majors(profile)):
            continue
        if not isinstance(b, str) or not BUILD.fullmatch(b) or not isinstance(url, str):
            continue
        try:
            apple_url(url)
            size = int(item['filesize'])
        except (FirmwareError, KeyError, TypeError, ValueError):
            continue
        if size <= 0:
            continue
        entry = {'version': v, 'build': b, 'url': url, 'size': size, 'source': 'ipsw'}
        entries.append(entry)
    return entries


def fetch_catalog(profile):
    entries = catalog_entries(
        get_json(API_URL.format(profile['device']), {'api.ipsw.me'}), profile)
    require(entries, '没有找到该机型的 iOS {} 正式固件'.format('、'.join(supported_majors(profile))))
    return entries


def fetch_keys():
    records = get_json(KEY_URL, {'gist.githubusercontent.com'})
    require(isinstance(records, list), '公开密钥资料的格式不符合预期')
    return records


def matching_keys(records, release, profile):
    name = urllib.parse.unquote(PurePosixPath(urllib.parse.urlsplit(release['url']).path).name)
    matches = []
    for row in records:
        if not isinstance(row, dict) or row.get('build') != release['build']:
            continue
        if row.get('file') != profile['ibec']:
            continue
        if row.get('fw') != name:
            continue
        if (isinstance(row.get('key'), str) and KEY_HEX.fullmatch(row['key']) and
                isinstance(row.get('kbag'), str) and KEY_HEX.fullmatch(row['kbag'])):
            matches.append(row)
    return matches


def major_versions(entries, major):
    return [row for row in entries if row['version'].split('.')[0] == major
            and row['version'] not in EXCLUDED_VERSIONS]


def fallback_release(entries, requested_version, records, profile, manual_key=None):
    if requested_version in EXCLUDED_VERSIONS:
        return None
    parts = requested_version.split('.')
    if len(parts) < 3:
        return None
    version = '.'.join(parts[:2])
    return next((row for row in entries if row['version'] == version and
                 (manual_key or matching_keys(records, row, profile))), None)


def prompt_selection(entries, records, profile, manual_key=None, read=input, write=print):
    def confirm_http(release):
        if urllib.parse.urlsplit(release['url']).scheme != 'http':
            return True
        write('此固件使用苹果的 HTTP 旧链接，连接未加密；传输内容可能被中途篡改。')
        return read('输入 HTTP 确认使用该链接，其余输入返回版本列表：').strip() == 'HTTP'

    majors = supported_majors(profile)
    major_choices = {str(index): major for index, major in enumerate(majors, 1)}
    while True:
        write('\n选择要制作的 Ramdisk 大版本：')
        for choice, major in major_choices.items():
            write('  {}  iOS {}'.format(choice, major))
        write('  Q  返回')
        choice = read('请选择：').strip()
        if choice in ('q', 'Q'):
            return None
        if choice not in major_choices:
            write('请输入列表中的编号或 Q。')
            continue
        major = major_choices[choice]
        rows = major_versions(entries, major)
        while True:
            write('\n{} 可查询的 iOS {} 固件：'.format(profile['device'], major))
            for i, row in enumerate(rows, 1):
                if matching_keys(records, row, profile):
                    note = ''
                elif manual_key:
                    note = '  [使用已导入的 iBEC key]'
                else:
                    note = '  [缺少公开 iBEC 资料]'
                write(' {:>3}  {:<8} ({}){}'.format(i, row['version'], row['build'], note))
            write('   M  手动输入目标版本（缺失时可尝试回退）\n   Q  返回大版本')
            answer = read('请选择：').strip()
            if answer in ('q', 'Q'):
                break
            selected = None
            if answer.lower() == 'm':
                target = read('输入目标版本，例如 {}.1.2（留空取消）：'.format(major)).strip()
                if not target:
                    continue
                if not VERSION.fullmatch(target) or target.split('.')[0] != major:
                    write('请输入当前大版本中的有效版本号。')
                    continue
                if target in EXCLUDED_VERSIONS:
                    write('当前工具不提供该版本。')
                    continue
                candidates = [row for row in rows if row['version'] == target]
                if len(candidates) > 1:
                    write('该版本有多个构建号，请从列表中选择具体构建。')
                    continue
                selected = candidates[0] if candidates else None
            elif answer.isdigit() and 1 <= int(answer) <= len(rows):
                selected = rows[int(answer) - 1]
                target = selected['version']
            else:
                write('请输入列表中的编号、M 或 Q。')
                continue
            if selected and (manual_key or matching_keys(records, selected, profile)):
                if confirm_http(selected):
                    return target, selected
                continue
            fallback = fallback_release(rows, target, records, profile, manual_key)
            if fallback:
                write('目标版本 {} 不具备所需材料；实际将使用 {} ({})。'.format(
                    target, fallback['version'], fallback['build']))
                if (read('输入 Y 确认使用该回退版本，其余输入返回列表：').strip().lower() == 'y'
                        and confirm_http(fallback)):
                    return target, fallback
            else:
                write('没有找到对应的两级版本材料，请从同一大版本列表中选择有资料的版本。')


class RangeFile(io.RawIOBase):
    """Small seekable HTTPS reader; rejects servers that ignore byte ranges."""
    def __init__(self, url, size, chunk_size=1024 * 1024):
        super().__init__()
        self.url = apple_url(url)
        self.size = size
        self.chunk_size = chunk_size
        self.position = 0
        self.cache_start = 0
        self.cache = b''
        self.network_bytes = 0

    def readable(self): return True
    def seekable(self): return True
    def tell(self): return self.position

    def seek(self, offset, whence=os.SEEK_SET):
        if whence == os.SEEK_SET: pos = offset
        elif whence == os.SEEK_CUR: pos = self.position + offset
        elif whence == os.SEEK_END: pos = self.size + offset
        else: raise ValueError('bad whence')
        if pos < 0: raise ValueError('negative seek')
        self.position = pos
        return pos

    def _fill(self, minimum):
        start = self.position
        end = min(self.size, start + max(self.chunk_size, minimum)) - 1
        if end < start:
            return
        with open_url(self.url, APPLE_HOSTS, {'Range': 'bytes={}-{}'.format(start, end)}) as response:
            expected = 'bytes {}-{}/{}'.format(start, end, self.size)
            require(response.status == 206 and response.headers.get('Content-Range') == expected,
                    '苹果服务器没有返回预期的分段数据；未改为下载完整固件')
            data = response.read(end - start + 2)
        require(len(data) == end - start + 1, '固件分段下载不完整')
        self.network_bytes += len(data)
        self.cache_start, self.cache = start, data

    def read(self, size=-1):
        if size is None or size < 0:
            size = self.size - self.position
        size = min(size, max(0, self.size - self.position))
        # Zip central-directory reads and streamed component reads should be bounded.
        require(size <= 16 * 1024 * 1024, '固件读取请求异常，已停止')
        out = bytearray()
        while len(out) < size:
            index = self.position - self.cache_start
            if index < 0 or index >= len(self.cache):
                self._fill(min(size - len(out), self.chunk_size))
                index = 0
            count = min(size - len(out), len(self.cache) - index)
            require(count > 0, '固件分段读取异常')
            out.extend(self.cache[index:index + count])
            self.position += count
        return bytes(out)


def safe_member(name):
    require(isinstance(name, str) and '\\' not in name, '固件组件路径无效')
    path = PurePosixPath(name)
    require(not path.is_absolute() and path.parts and
            all(p not in ('', '.', '..') and ':' not in p for p in path.parts),
            '固件组件路径不安全')
    return path


def plist_int(value):
    if isinstance(value, int): return value
    if isinstance(value, str): return int(value, 0)
    raise ValueError('not an integer')


def archive_layout(release):
    """Return the fixed Restore-IPSW layout used by this A12-family tool."""
    require(release.get('source', 'ipsw') == 'ipsw', '仅支持 Restore IPSW')
    return 'BuildManifest.plist', '', 'Erase'


def manifest_components(data, profile, release):
    try:
        manifest = plistlib.loads(data)
        _, prefix, behavior = archive_layout(release)
        require(manifest.get('ProductVersion') == release['version'] and
                manifest.get('ProductBuildVersion') == release['build'], '固件清单的版本或构建号不符')
        require(profile['device'] in manifest.get('SupportedProductTypes', []), '固件清单不支持所选机型')
        identities = []
        for ident in manifest.get('BuildIdentities', []):
            try:
                info = ident.get('Info', {})
                if (info.get('DeviceClass', '').lower() == profile['board'] and
                    plist_int(ident.get('ApChipID')) == profile.get('cpid', 0x8020) and
                    plist_int(ident.get('ApBoardID')) == profile['bdid'] and
                    info.get('RestoreBehavior') == behavior):
                    identities.append(ident)
            except (ValueError, TypeError):
                continue
        require(len(identities) == 1, '无法唯一确定所选机型的固件清单')
        mapping, identity_manifest = {}, identities[0]['Manifest']
        for component in REQUIRED_COMPONENTS:
            path = identity_manifest[component]['Info']['Path']
            path = safe_member(path)
            if prefix:
                path = safe_member(str(PurePosixPath(prefix) / path))
            mapping[component] = str(path)
        for component in OPTIONAL_COMPONENTS:
            record = identity_manifest.get(component)
            info = record.get('Info') if isinstance(record, dict) else None
            path = info.get('Path') if isinstance(info, dict) else None
            if not isinstance(path, str) or not path:
                continue
            path = safe_member(path)
            if prefix:
                path = safe_member(str(PurePosixPath(prefix) / path))
            mapping[component] = str(path)
        require(PurePosixPath(mapping['iBEC']).name == profile['ibec'], '固件 iBEC 与机型不符')
        return mapping
    except (ValueError, TypeError, KeyError, plistlib.InvalidFileException) as exc:
        raise FirmwareError('固件清单缺少需要的组件或格式无效：{}'.format(exc)) from exc


def der_node(data, start, limit):
    require(start + 2 <= limit, 'iBEC DER 文件头不完整')
    tag, length = data[start], data[start + 1]
    pos = start + 2
    if length & 0x80:
        count = length & 0x7f
        require(0 < count <= 4 and pos + count <= limit, 'iBEC DER 长度无效')
        length = int.from_bytes(data[pos:pos + count], 'big')
        pos += count
    require(pos + length <= limit, 'iBEC DER 数据截断')
    return tag, pos, pos + length


def der_children(data, start, end):
    result = []
    while start < end:
        tag, content, next_pos = der_node(data, start, end)
        result.append((tag, content, next_pos))
        start = next_pos
    require(start == end, 'iBEC DER 内容无效')
    return result


def ibec_kbags(data):
    tag, start, end = der_node(data, 0, len(data))
    require(tag == 0x30 and end == len(data), 'iBEC 不是预期的 IM4P')
    children = der_children(data, start, end)
    require(len(children) >= 5 and data[children[0][1]:children[0][2]] == b'IM4P',
            'iBEC IM4P 标记缺失')
    tag, start, end = children[4]
    require(tag == 4, 'iBEC 缺少加密 KBAG')
    tag, inner, finish = der_node(data, start, end)
    require(tag == 0x30 and finish == end, 'iBEC KBAG 结构不符合预期')
    bags = []
    for bag_tag, a, b in der_children(data, inner, finish):
        require(bag_tag == 0x30, 'iBEC KBAG 条目无效')
        fields = der_children(data, a, b)
        require(len(fields) == 3 and fields[0][0] == 2 and fields[1][0] == 4 and fields[2][0] == 4,
                'iBEC KBAG 字段无效')
        iv = data[fields[1][1]:fields[1][2]]
        key = data[fields[2][1]:fields[2][2]]
        require(len(iv) == 16 and len(key) == 32, 'iBEC KBAG 长度无效')
        bags.append((iv + key).hex())
    require(bags, 'iBEC 中没有 KBAG')
    return bags


def select_key(records, release, profile, data, manual_key=None):
    bags = set(ibec_kbags(data))
    matches = [row for row in matching_keys(records, release, profile) if row['kbag'].lower() in bags]
    unique = {row['key'].lower() for row in matches}
    if len(unique) == 1:
        return next(iter(unique))
    if manual_key is not None:
        require(isinstance(manual_key, str) and KEY_HEX.fullmatch(manual_key),
                '导入的 iBEC key 格式无效')
        return manual_key.lower()
    raise FirmwareError('公开 iBEC 资料与下载文件的 KBAG 不匹配；可导入已核对的公开 iBEC key 后重试')


def extract_member(archive, member, target):
    safe_member(member)
    try:
        info = archive.getinfo(member)
    except KeyError as exc:
        raise FirmwareError('固件中缺少组件：{}'.format(member)) from exc
    require(not info.is_dir() and not (info.flag_bits & 1), '固件组件是目录或使用不支持的 ZIP 加密')
    require(0 < info.file_size <= 1024 * 1024 * 1024, '固件组件大小异常：{}'.format(member))
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + '.part')
    try:
        with archive.open(info, 'r') as source, temporary.open('xb') as output:
            shutil.copyfileobj(source, output, length=1024 * 1024)
        require(temporary.stat().st_size == info.file_size, '固件组件下载不完整')
        os.replace(temporary, target)
    finally:
        if temporary.exists(): temporary.unlink()


def prepare(profile, target_version, release, records, output, manual_key=None):
    require(target_version not in EXCLUDED_VERSIONS and
            release.get('version') not in EXCLUDED_VERSIONS,
            '当前工具不提供该版本')
    output.mkdir(parents=True, exist_ok=True)
    require(not any(output.iterdir()), '下载目录不是空目录，拒绝覆盖')
    reader = RangeFile(release['url'], release['size'])
    try:
        with zipfile.ZipFile(reader) as archive:
            manifest_path, _, _ = archive_layout(release)
            info = archive.getinfo(manifest_path)
            require(0 < info.file_size <= 20 * 1024 * 1024, '固件清单大小异常')
            manifest = archive.read(info)
            paths = manifest_components(manifest, profile, release)
            (output / 'BuildManifest.plist').write_bytes(manifest)
            for component, name in paths.items():
                print('下载 {}：{}'.format(component, name), flush=True)
                extract_member(archive, name, output / 'components' / Path(*safe_member(name).parts))
                if component == 'iBEC':
                    ibec_path = output / 'components' / Path(*safe_member(name).parts)
                    key = select_key(records, release, profile, ibec_path.read_bytes(), manual_key)
                    (output / 'ibec-key.txt').write_text(key + '\n', encoding='ascii')
            selection = {'device': profile['device'], 'board': profile['board'],
                         'target_version': target_version, 'version': release['version'],
                         'build': release['build'], 'firmware_url': release['url'],
                         'firmware_size': release['size'], 'http_bytes': reader.network_bytes,
                          'source': release.get('source', 'ipsw'),
                          'manifest_path': manifest_path, 'components': paths}
            (output / 'selection.json').write_text(json.dumps(selection, indent=2, ensure_ascii=False) + '\n',
                                                   encoding='utf-8')
            print('固件材料已准备：{} / {}（Restore IPSW）；联网读取约 {:.1f} MiB。'.format(
                release['version'], release['build'], reader.network_bytes / 1048576), flush=True)
            return selection
    except (zipfile.BadZipFile, KeyError, OSError, EOFError) as exc:
        raise FirmwareError('读取固件失败：{}'.format(exc)) from exc


def main(argv=None):
    parser = argparse.ArgumentParser(description='选择并按需下载 A12 Ramdisk 固件材料')
    parser.add_argument('--device', choices=sorted(PROFILES), required=True)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args(argv)
    profile = PROFILES[args.device]
    try:
        print('联网查询 {} 的固件目录与公开 iBEC 资料；不发送 ECID。'.format(profile['device']), flush=True)
        entries, records = fetch_catalog(profile), fetch_keys()
        selected = prompt_selection(entries, records, profile)
        if selected is None:
            print('已取消。')
            return 2
        target, release = selected
        prepare(profile, target, release, records, args.output)
        return 0
    except (FirmwareError, KeyboardInterrupt) as exc:
        print('\n固件准备未完成：{}'.format(exc or '用户中断'), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
