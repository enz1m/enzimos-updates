#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Prepare canonical native Rust package inputs from a verified immutable release."""
import argparse,hashlib,json,shutil
from pathlib import Path
from urllib.parse import urlsplit
base=Path(__file__).resolve().parent

def release_material(public, url, lab_http):
    # The public half of a release: bootstrap root, client configuration and
    # the package release key. Anything private is refused.
    public=public.resolve(strict=True)
    root=(public/'root.json').read_bytes()
    signed=json.loads(root)['signed']
    if signed.get('_type')!='root' or signed.get('version')!=1:raise ValueError('version 1 TUF root required')
    key=(public/'package-signer.asc').read_text()
    if not key.startswith('-----BEGIN PGP PUBLIC KEY BLOCK-----') or 'PRIVATE' in key:raise ValueError('armored public package key required')
    fpr=(public/'package-signer.fingerprint').read_text().strip()
    if len(fpr)!=40 or any(c not in '0123456789ABCDEF' for c in fpr):raise ValueError('package signer fingerprint')
    base=url.rstrip('/')
    address=urlsplit(base)
    if any(ord(c)<33 or ord(c)==127 for c in base) or not address.hostname or address.username is not None or address.password is not None or address.query or address.fragment:
        raise ValueError('canonical update address required, without credentials, query or fragment')
    if address.port is not None and not 1<=address.port<=65535:raise ValueError('invalid update port')
    loopback=address.hostname in ('127.0.0.1','10.0.2.2','::1')
    if not (address.scheme=='https' or (address.scheme=='http' and lab_http and loopback)):raise ValueError('https update address required (or --lab-http on loopback or the QEMU host)')
    config={'schema':1,'root':'/etc/enzimos/updates/root.json','state':'/var/lib/enzimos-control/updates','metadata_url':base+'/metadata/','targets_url':base+'/targets/','channel':'main','lab_http':lab_http}
    return {'root.json':root,'release-signer.fingerprint':(fpr+'\n').encode(),'updates.json':(json.dumps(config,indent=2)+'\n').encode()}

ENROLL_UNIT='''# SPDX-License-Identifier: MIT
[Unit]
Description=Enroll this release's verified update configuration
ConditionPathExists=!/etc/enzimos/updates.json
ConditionPathExists=/usr/share/enzimos/updates/updates.json
Requires=enzimos-archive-enroll.service
After=enzimos-archive-enroll.service
Before=enzimos-update-refresh.service
[Service]
Type=oneshot
ExecStart=/usr/lib/enzimos/enzimos-updates-enroll
UMask=0022
PrivateNetwork=yes
[Install]
WantedBy=multi-user.target
'''

def rust_candidate(release, output, material=None):
    """Prepare canonical native paths from an immutable candidate; never install."""
    release=release.resolve(strict=True)
    manifest = json.loads((release / 'manifest.json').read_text())
    binaries = ('enzimos-updates', 'enzimos-update-worker')
    metadata = ('artifacts.json', 'summary.json', 'source-heads.json')
    required = {*binaries, *metadata}
    if not required.issubset(manifest):
        raise ValueError('candidate manifest omits required inputs')

    verified = {}
    for name, digest in manifest.items():
        if Path(name).name != name:
            raise ValueError('noncanonical candidate member')
        path = release / name
        if path.is_symlink() or not path.is_file():
            raise ValueError('candidate member is not an original regular file')
        if name in required:
            if not 0 < path.stat().st_size <= 32 * 1024 * 1024:
                raise ValueError('candidate member size bound')
            body = path.read_bytes()
            actual = hashlib.sha256(body).hexdigest()
            verified[name] = body
        else:
            with path.open('rb') as stream:
                actual = hashlib.file_digest(stream, 'sha256').hexdigest()
        if actual != digest:
            raise ValueError('candidate manifest changed')

    artifacts = json.loads(verified['artifacts.json'])
    source_heads = json.loads(verified['source-heads.json'])
    if json.loads(verified['summary.json'])['result'] != 'PASS':
        raise ValueError('release build did not pass')
    for name in binaries:
        body = verified[name]
        row = artifacts[name]
        if not body.startswith(b'\x7fELF') or len(body) != row['bytes'] or manifest[name] != row['sha256']:
            raise ValueError('native image differs from release authority')
    if output.exists() or output.is_symlink():raise ValueError('fresh candidate output required')
    output.mkdir(parents=True,mode=0o700)
    root=output/'root'
    def write(name,body,mode=0o644):
        path=root/name;path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(body if isinstance(body,bytes) else body.encode());path.chmod(mode)
    # The binaries ship in enzimos-rust-updates; this package adds the launcher and units.
    write('usr/bin/enzimos-updates','#!/bin/sh\nexec /usr/lib/enzimos-native/enzimos-updates "$@"\n',0o755)
    enrollment = 'Requires=enzimos-updates-enroll.service\nAfter=enzimos-updates-enroll.service\n' if material else ''
    write('usr/lib/systemd/system/enzimos-update-refresh.service',f'''# SPDX-License-Identifier: MIT
[Unit]
Description=Check for enzimOS system updates
{enrollment}ConditionPathExists=/etc/enzimos/updates.json
After=network-online.target time-sync.target
Wants=network-online.target time-sync.target
[Service]
Type=oneshot
ExecStart=/usr/bin/enzimos-updates refresh
Nice=19
IOSchedulingClass=best-effort
IOSchedulingPriority=7
UMask=0077
# Admission checks the original system mount namespace and control volume.
LimitCORE=0
LimitNOFILE=16384
TimeoutStartSec=3h
''')
    write('usr/lib/systemd/system/enzimos-update-refresh.timer','''# SPDX-License-Identifier: MIT
[Unit]
Description=Periodically check enzimOS update delivery
[Timer]
OnBootSec=10min
OnUnitActiveSec=6h
RandomizedDelaySec=30min
Persistent=true
[Install]
WantedBy=timers.target
''')
    write('usr/share/enzimos/updates/rolling-supported','1\n')
    timer = root/'usr/lib/systemd/system/timers.target.wants/enzimos-update-refresh.timer'
    timer.parent.mkdir(parents=True,exist_ok=True)
    timer.symlink_to('../enzimos-update-refresh.timer')
    if material:
        # A release build carries its public update material; first boot
        # installs the configuration and enrolls the signer, then refresh runs.
        for name,body in material.items():write('usr/share/enzimos/updates/'+name,body)
        write('usr/lib/enzimos/enzimos-updates-enroll',(base/'package/release/enzimos-updates-enroll').read_bytes(),0o755)
        write('usr/lib/systemd/system/enzimos-updates-enroll.service',ENROLL_UNIT)
        link = root/'usr/lib/systemd/system/multi-user.target.wants/enzimos-updates-enroll.service'
        link.parent.mkdir(parents=True,exist_ok=True)
        link.symlink_to('../enzimos-updates-enroll.service')
    write('usr/lib/tmpfiles.d/enzimos-updates.conf','d /var/lib/enzimos-control/updates 0700 root root -\nd /var/lib/enzimos-update-cohort 0700 root root -\n')
    write('usr/share/licenses/enzimos-update-client/LICENSE',(base/'LICENSE').read_bytes())
    (output/'candidate.json').write_text(json.dumps({'schema':1,'source_heads':source_heads,'binaries':{name:artifacts[name] for name in binaries},'canonical_client':'usr/bin/enzimos-updates','automatic_activation':bool(material),'release_update_material':sorted(material) if material else [],'installed_qualification':False},indent=2)+'\n')

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--rust-release',type=Path,required=True,help='immutable successful Rust release candidate directory')
parser.add_argument('--output',type=Path,required=True,help='fresh package output directory')
parser.add_argument('--release-public',type=Path,help='public release material: root.json, package-signer.asc, package-signer.fingerprint')
parser.add_argument('--update-url',help='update server base address (with --release-public)')
parser.add_argument('--lab-http',action='store_true',help='a lab server over plain HTTP on loopback or the QEMU host')
args=parser.parse_args()
if bool(args.release_public)!=bool(args.update_url):parser.error('--release-public and --update-url go together')
rust_candidate(args.rust_release,args.output,release_material(args.release_public,args.update_url,args.lab_http) if args.release_public else None)
