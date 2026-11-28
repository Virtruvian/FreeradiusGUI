"""Disposable PEAP/MSCHAPv2 lab; no AD or live runtime access."""
import grp
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import subprocess
import sys
import tempfile
import time

check=runpy.run_path('/usr/local/bin/eap-check.py')
RAM=check['RAM']
ROOT=Path('/lab-fixtures/server-root.crt')
SECRET='SyntheticSyntaxOnly2026'
USER='freeradiusui-peap-client'

# No PAP fallback, no Auth-Type Accept, no credential bypass.
INNER='''server freeradiusui_peap_inner {
    authorize {
        if (&User-Name != "freeradiusui-peap-client") {
            reject
        }
        peap_lab_users
        mschap
        eap
    }
    authenticate {
        Auth-Type MS-CHAP {
            mschap
        }
        eap
    }
}
'''
EAP='''eap {
    default_eap_type = peap
    ignore_unknown_eap_types = no
    tls-config tls-common {
        private_key_file = "CERT_DIR/server.key"
        certificate_file = "CERT_DIR/server.pem"
        ca_file = "CERT_DIR/roots.pem"
        auto_chain = no
        tls_min_version = "1.2"
        tls_max_version = "1.2"
        cache {
            enable = no
        }
    }
    peap {
        tls = tls-common
        default_eap_type = mschapv2
        copy_request_to_tunnel = no
        use_tunneled_reply = no
        virtual_server = freeradiusui_peap_inner
        require_client_cert = no
    }
    mschapv2 {
    }
}
'''
USERS='''files peap_lab_users {
    filename = "USER_FILE"
}
'''

def probe(top,dns,user,password,expected,log,daemon,label):
    cfg=top/'supplicant.conf'
    cfg.write_text('network={\n'
        '    key_mgmt=WPA-EAP\n'
        '    eap=PEAP\n'
        f'    identity="{user}"\n'
        '    anonymous_identity="anonymous"\n'
        f'    password="{password}"\n'
        f'    ca_cert="{ROOT}"\n'
        f'    domain_match="{dns}"\n'
        '    phase1="peapver=0 tls_disable_tlsv1_3=1"\n'
        '    phase2="auth=MSCHAPV2"\n'
        '}\n',encoding='ascii')
    offset=log.stat().st_size
    p=subprocess.run(['eapol_test','-c',str(cfg),'-a','127.0.0.1','-p','1812','-s',SECRET,'-t','10'],
                     stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=15)
    out=p.stdout.decode('utf-8','replace')
    with log.open('rb') as f:
        f.seek(offset)
        server=f.read().decode('utf-8','replace')
    if daemon.poll() is not None:
        raise RuntimeError('Daemon stopped')
    # No inner Access-Accept or intermediate challenge counts as a final reply.
    accepted=bool(re.search(r'(?m)^\(\d+\)\s+Sent Access-Accept\b',server))
    rejected=bool(re.search(r'(?m)^\(\d+\)\s+Sent Access-Reject\b',server))
    success=bool(re.search(r'(?m)^SUCCESS\s*$',out))
    failure=bool(re.search(r'(?m)^FAILURE\s*$',out))
    inner=bool(re.search(r'eap_mschapv2|EAP-MSCHAPV2|rlm_mschap',server,re.I))
    if expected=='accept':
        passed=p.returncode==0 and success and accepted and not rejected and inner
    else:
        passed=p.returncode!=0 and failure and rejected and not accepted and 'timed out' not in out.lower()
    print(f'{label}: {"PASS" if passed else "FAIL"} (accept={accepted}, reject={rejected}, inner_mschap={inner}, client_exit={p.returncode})',flush=True)
    if not passed:
        for name,pattern in (
            ('PEAP module',r'eap_peap'),
            ('inner virtual server',r'freeradiusui_peap_inner'),
            ('MSCHAP success',r'MS-CHAP2-Success|MS-CHAP2-Success'),
            ('MSCHAP failure',r'MS-CHAP-Error|MS-CHAP2-Response.*failed|MS-CHAP2-Response is incorrect'),
            ('known good password missing',r'No Cleartext-Password|No NT-Password|No known good password'),
            ('TLS verification failure',r'certificate verify failed|unknown ca|TLS.*fatal'),
        ):
            print(name+': '+('yes' if re.search(pattern,server,re.I) else 'not detected'),flush=True)
    return passed

def main():
    os.umask(0o077)
    if len(sys.argv)!=2 or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}',sys.argv[1]):
        raise ValueError('Expected test server DNS name')
    if set(os.listdir('/sys/class/net'))!={'lo'} or not RAM.is_mount():
        raise ValueError('Network isolation and dedicated tmpfs required')
    if not ROOT.is_file():
        raise ValueError('Missing public supplicant trust root')
    raw=sys.stdin.buffer.read(1024*1024+1)
    if len(raw)>1024*1024:
        raise ValueError('Oversized material')
    chain,key,roots=check['material'](json.loads(raw))
    gid=grp.getgrnam('freerad').gr_gid
    password=secrets.token_hex(24)
    wrong=secrets.token_hex(24)
    with tempfile.TemporaryDirectory(prefix='peap-functional-',dir=RAM) as tmp:
        top=Path(tmp)
        conf=check['prepare_config'](top,chain,key,roots,gid)
        userfile=conf/'mods-config/files/peap-lab'
        check['write'](userfile,f'"{USER}" Cleartext-Password := "{password}"\n'.encode('ascii'),gid)
        check['write'](conf/'mods-enabled/peap_lab_users',USERS.replace('USER_FILE',str(userfile)).encode(),gid)
        check['write'](conf/'mods-enabled/eap',EAP.replace('CERT_DIR',str(conf/'freeradiusui-eap')).encode(),gid)
        check['write'](conf/'sites-enabled/freeradiusui_peap_inner',INNER.encode(),gid)
        p=subprocess.run(['freeradius','-XC','-d',str(conf)],stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
        if p.returncode!=0:
            print('PEAP lab syntax: FAIL (details suppressed)',flush=True)
            return 1
        print('PEAP lab syntax: OK',flush=True)
        log=top/'radius-debug.log'
        with log.open('wb') as f:
            daemon=subprocess.Popen(['stdbuf','-oL','-eL','freeradius','-X','-d',str(conf)],
                stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT)
        try:
            for _ in range(50):
                if daemon.poll() is not None:
                    raise RuntimeError('Daemon startup failed')
                if b'Ready to process requests' in log.read_bytes():
                    break
                time.sleep(.2)
            else:
                raise RuntimeError('Daemon startup timed out')
            tests=[
                (USER,password,'accept','Correct synthetic credentials'),
                (USER,wrong,'reject','Wrong password'),
                ('freeradiusui-peap-unknown',password,'reject','Unknown identity'),
                (USER,password,'accept','Positive control after denials'),
            ]
            for user,pw,expected,label in tests:
                if not probe(top,sys.argv[1],user,pw,expected,log,daemon,label):
                    return 1
            print('PEAP-MSCHAPv2 functional lab: PASS',flush=True)
            return 0
        finally:
            if daemon.poll() is None:
                daemon.terminate()
                try:daemon.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait(timeout=5)

if __name__=='__main__':
    try:raise SystemExit(main())
    except Exception:
        print('PEAP lab failed (details suppressed)',file=sys.stderr,flush=True)
        raise SystemExit(1)
