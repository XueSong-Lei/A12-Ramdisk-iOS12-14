#!/usr/bin/env python3
"""Validate a generated chain for any dynamically selected A12-family profile."""
import argparse
import importlib.util
from pathlib import Path
import sys


HERE = Path(__file__).resolve().parent


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


metadata = load_module('check_chain_metadata', HERE / 'boot_metadata.py')
fw = load_module('check_chain_firmware', HERE / 'firmware_source.py')


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('--profile', choices=sorted(fw.PROFILES), required=True)
    parser.add_argument('--chain', type=Path, required=True)
    args = parser.parse_args(argv)
    profile = fw.PROFILES[args.profile]
    expected = {'device': profile['device'], 'board': profile['board'],
                'cpid': profile['cpid'], 'bdid': profile['bdid']}
    try:
        metadata.bind(args.chain, expected)
        print('启动文件检查通过：{} / {}'.format(expected['ios'], expected['build']))
        return 0
    except (OSError, ValueError, KeyError, metadata.MetadataError) as error:
        print('启动文件检查失败：{}'.format(error), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
