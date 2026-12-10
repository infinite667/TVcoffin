#!/usr/bin/env python3
"""
tvcoffin_scanner — probe TeamViewer installs for version + protocol.

Author: Murat Mehmeti <https://github.com/infinite667>
Fixed version: 15.84.7
"""
import socket
import struct
import subprocess
import os
import sys
import re
import argparse

AUTHOR = "Murat Mehmeti"
REPO = "https://github.com/infinite667"
FIXED_VERSION = (15, 84, 7)

TV_BINARY_PATHS = [
    '/opt/teamviewer/tv_bin/_teamviewerd',
    '/opt/teamviewer/tv_bin/TeamViewer',
    'C:\\Program Files\\TeamViewer\\TeamViewer.exe',
    'C:\\Program Files (x86)\\TeamViewer\\TeamViewer.exe',
    '/Applications/TeamViewer.app/Contents/MacOS/TeamViewer',
]


def parse_version(version_str):
    parts = re.findall(r'\d+', version_str)
    return tuple(int(p) for p in parts[:3]) if len(parts) >= 3 else None


def check_local():
    results = []
    for cmd in ['teamviewer --version', 'teamviewer version']:
        try:
            out = subprocess.check_output(cmd.split(), stderr=subprocess.DEVNULL, timeout=5)
            m = re.search(r'(\d+\.\d+\.\d+)', out.decode())
            if m:
                v = parse_version(m.group(1))
                if v:
                    results.append(('cli', m.group(1), v)); break
        except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired):
            continue
    for path in TV_BINARY_PATHS:
        if os.path.isfile(path):
            try:
                out = subprocess.check_output(['strings', path], stderr=subprocess.DEVNULL, timeout=30)
                for line in out.decode(errors='replace').splitlines():
                    m = re.match(r'^15\.\d+\.\d+$', line.strip())
                    if m:
                        v = parse_version(m.group(0))
                        if v and v[0] == 15:
                            results.append((path, m.group(0), v)); break
            except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired):
                continue
    for cmd in ['dpkg -l teamviewer', 'rpm -q teamviewer']:
        try:
            out = subprocess.check_output(cmd.split(), stderr=subprocess.DEVNULL, timeout=5)
            m = re.search(r'(\d+\.\d+\.\d+)', out.decode())
            if m:
                v = parse_version(m.group(1))
                if v:
                    results.append(('package', m.group(1), v)); break
        except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired):
            continue
    return results


def check_remote(host, port=5938, timeout=5):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout); s.connect((host, port))
        hello = struct.pack('<IIII', 0x00000001, 0x00000000, 0x1b, 0x18)
        hello += b'\x00' * 8
        hello += struct.pack('<III', 0x00800057, 0x00000001, 0x00008014)
        hello += os.urandom(16)
        frame = struct.pack('<BBI', 0x11, 0x30, 0x0a) + b'\x00'
        frame += struct.pack('<I', len(hello)) + hello
        s.sendall(frame)
        hdr = b''
        while len(hdr) < 8:
            chunk = s.recv(8 - len(hdr))
            if not chunk:
                s.close(); return 'no_response', None
            hdr += chunk
        if hdr[0:2] == b'\x11\x30':
            payload_sz = struct.unpack_from('<I', hdr, 4)[0]
            payload = b''
            while len(payload) < payload_sz:
                chunk = s.recv(payload_sz - len(payload))
                if not chunk: break
                payload += chunk
            s.close()
            return 'teamviewer', len(payload)
        s.close()
        return 'unknown', None
    except ConnectionRefusedError:
        return 'closed', None
    except socket.timeout:
        return 'timeout', None
    except Exception as e:
        return 'error', str(e)


def main():
    p = argparse.ArgumentParser(
        description=f'tvcoffin_scanner — by {AUTHOR} <{REPO}>')
    p.add_argument('--local', action='store_true')
    p.add_argument('--remote', metavar='HOST')
    p.add_argument('--port', type=int, default=5938)
    p.add_argument('--network', metavar='CIDR')
    args = p.parse_args()

    print('tvcoffin_scanner')
    print(f'Author: {AUTHOR} <{REPO}>')
    print(f'Fixed version: {".".join(str(x) for x in FIXED_VERSION)}')
    print()

    if args.local or (not args.remote and not args.network):
        print('[*] Checking local installation...')
        results = check_local()
        if not results:
            print('[-] No TeamViewer installation detected')
        else:
            for source, version_str, version_tuple in results:
                if version_tuple < FIXED_VERSION:
                    print(f'[!] VULNERABLE -- TeamViewer {version_str} ({source})')
                    print(f'    Update to {".".join(str(x) for x in FIXED_VERSION)} or later')
                else:
                    print(f'[+] SAFE -- TeamViewer {version_str} ({source})')
        print()

    if args.remote:
        print(f'[*] Probing {args.remote}:{args.port}...')
        status, info = check_remote(args.remote, args.port)
        if status == 'teamviewer':
            print(f'[!] TeamViewer protocol detected ({info}B response)')
            print(f'    Host may be vulnerable -- verify version manually')
        elif status == 'closed':
            print('[-] Port closed')
        elif status == 'timeout':
            print('[-] Connection timed out')
        else:
            print(f'[-] {status}: {info}')
        print()

    if args.network:
        import ipaddress
        try:
            network = ipaddress.ip_network(args.network, strict=False)
        except ValueError as e:
            print(f'[-] Invalid network: {e}'); sys.exit(1)
        hosts = list(network.hosts())
        print(f'[*] Scanning {len(hosts)} hosts on port {args.port}...')
        vulnerable = []
        for host in hosts:
            status, info = check_remote(str(host), args.port, timeout=2)
            if status == 'teamviewer':
                print(f'  [!] {host} -- TeamViewer detected')
                vulnerable.append(str(host))
        print()
        if vulnerable:
            print(f'[!] Found {len(vulnerable)} potential targets:')
            for h in vulnerable:
                print(f'    {h}')
        else:
            print('[+] No TeamViewer instances found')


if __name__ == '__main__':
    main()