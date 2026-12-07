#!/usr/bin/env python3
"""Check catalog, key-list and one Restore IPSW byte without a phone."""
import importlib.util
from pathlib import Path
import platform
import ssl
import sys
import urllib.request


spec = importlib.util.spec_from_file_location(
    'firmware_source', Path(__file__).with_name('firmware_source.py'))
fw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fw)


def main():
    print('A12-Ramdisk 联网诊断：不连接手机、不发送 ECID、不下载完整固件。', flush=True)
    print('Python:', sys.executable)
    print('Python 版本:', platform.python_version())
    print('SSL:', ssl.OPENSSL_VERSION)
    paths = ssl.get_default_verify_paths()
    print('默认 CA 文件:', paths.cafile or '未找到')
    print('默认 CA 目录:', paths.capath or '未找到')
    print('随包 CA:', '存在' if fw.CA_BUNDLE.is_file() else '缺失')
    proxies = urllib.request.getproxies()
    print('系统或环境代理:', '检测到' if any(proxies.get(key) for key in ('http', 'https')) else '未检测到')
    errors = 0
    catalog = []
    print('\n检查固件版本目录 api.ipsw.me …', flush=True)
    try:
        catalog = fw.fetch_catalog(fw.PROFILES['xr'])
        print('成功；取得 {} 条 XR Restore IPSW 记录。'.format(len(catalog)), flush=True)
    except Exception as error:
        errors += 1
        print('失败：{}: {}'.format(type(error).__name__, error), flush=True)
    print('\n检查公开 iBEC 资料 gist.githubusercontent.com …', flush=True)
    try:
        records = fw.fetch_keys()
        print('成功；取得 {} 条记录。'.format(len(records)), flush=True)
    except Exception as error:
        errors += 1
        print('失败：{}: {}'.format(type(error).__name__, error), flush=True)
    print('\n检查苹果固件服务器的分段下载 …', flush=True)
    try:
        fw.require(catalog, '没有可用于范围测试的 Restore IPSW')
        with fw.open_url(catalog[0]['url'], fw.APPLE_HOSTS, {'Range': 'bytes=0-0'}) as response:
            content_range = response.headers.get('Content-Range', '')
            data = response.read(2)
            fw.require(response.status == 206 and content_range.startswith('bytes 0-0/') and len(data) == 1,
                       '苹果服务器未返回预期的一个字节范围')
        print('成功；只读取 1 字节。', flush=True)
    except Exception as error:
        errors += 1
        print('失败：{}: {}'.format(type(error).__name__, error), flush=True)
    print('\n证书路径：{}'.format('默认及随包 CA' if fw._use_extra_ca else '默认 CA'), flush=True)
    print('诊断结果：{}'.format('3 项均可连接' if not errors else '{} 项未通过，请保留本日志'.format(errors)), flush=True)
    return 1 if errors else 0


if __name__ == '__main__':
    raise SystemExit(main())
