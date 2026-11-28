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
        # Register the legacy MSCHAP Auth-Type too, as in the packaged
        # inner-tunnel. rlm_eap_mschapv2 looks up MSCHAP before MS-CHAP.
        mschap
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

# Only the disposable lab subprocesses get this provider configuration.
# TLS protocol minimum, certificate checks and cipher security level are unchanged.
OPENSSL_COMPAT='''openssl_conf = openssl_init
config_diagnostics = 1

[openssl_init]
providers = provider_sect

[provider_sect]
default = default_sect
legacy = legacy_sect

[default_sect]
activate = 1

[legacy_sect]
activate = 1
'''

def crypto_environment(top):
    conf=top/'openssl-peap-lab.cnf'
    conf.write_text(OPENSSL_COMPAT,encoding='ascii')
    os.chown(conf,0,grp.getgrnam('freerad').gr_gid)
    conf.chmod(0o640)
    env=dict(os.environ,OPENSSL_CONF=str(conf))
    # Confirm MD4 and DES are actually available, using fixed test data.
    for args,data in (
        (['openssl','dgst','-md4'],b'abc'),
        (['openssl','enc','-des-ecb','-K','0123456789abcdef','-nopad'],bytes(8)),
    ):
        result=subprocess.run(args,input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                              env=env,timeout=5)
        if result.returncode!=0:
            raise RuntimeError('Lab cryptographic provider unavailable')
    print('PEAP lab legacy primitive check: OK (lab processes only)',flush=True)
    return env

def diagnostics(server,client):
    # Report only fixed labels, module return codes and known EAP/reply types.
    # Do not print raw log lines: they can contain passwords and session keys.
    print('===== FILTERED PEAP DIAGNOSTICS =====',flush=True)
    checks=(
        ('PEAP module',r'\beap_peap\s*:'),
        ('Inner identity received',r'Got inner identity|Got tunneled identity'),
        ('Expected inner identity',r'Got inner identity [\x27"]?freeradiusui-peap-client\b|Got tunneled identity of freeradiusui-peap-client\b'),
        ('Inner virtual server reached',r'Sending tunneled request to freeradiusui_peap_inner|server freeradiusui_peap_inner \{'),
        ('Inner identity guard rejected',r'if\s*\([^)]*User-Name\s*!=\s*"freeradiusui-peap-client"[^)]*\)\s*->\s*TRUE'),
        ('Inner identity guard passed',r'if\s*\([^)]*User-Name\s*!=\s*"freeradiusui-peap-client"[^)]*\)\s*->\s*FALSE'),
        ('Synthetic account matched',r'peap_lab_users:.*Matched entry'),
        ('Inner EAP type selected',r'Found &control:EAP-Type = (?:mschapv2|MS-CHAP-V2)|Setting default EAP type for tunneled EAP session'),
        ('MSCHAPv2 module reached',r'\beap_mschapv2\s*:'),
        ('MSCHAP password check reached',r'Client is using MS-CHAPv2|Found Cleartext-Password, hashing to create NT-Password|Found NT-Password'),
        ('MSCHAP success',r'MSCHAP Success|MS-CHAP2-Success|Tunneled authentication was successful'),
        ('MSCHAP failure',r'MSCHAP Failure|MS-CHAP-Error|MS-CHAP2-Response is incorrect'),
        ('Known good password missing',r'No Cleartext-Password|No NT-Password|No known good password'),
        ('NT hash generation failed',r'Failed generating NT-Password'),
        ('Auth-Type missing',r'No Auth-Type found'),
        ('Authentication subsection missing',r'Auth-Type sub-section not found'),
        ('EAP handler or selection failed',r'Failed in handler|Failed in EAP select'),
        ('EAP State missing or invalid',r'EAP requires the State attribute|mangled the State attribute'),
        ('EAP session lookup failed',r'No EAP session matching state|EAP-response to an unknown EAP-request'),
        ('EAP identity mismatch',r'Identity does not match User-Name'),
        ('EAP method mismatch',r'EAP type is wrong|We expected EAP type'),
        ('MSCHAP response malformed',r'Sent CHALLENGE expecting RESPONSE|Response is too short|Response is of incorrect length|Response contains contradictory length'),
        ('MSCHAP response failed before verification',r'No MS-CHAP2-Success or MS-CHAP-Error was found'),
        ('Server crypto error',r"Couldn't init MD4|Failed generating NT-Password|unsupported algorithm|digital envelope routines"),
        ('PEAP inner rejection',r'Tunneled authentication was rejected|Got tunneled reply code 3'),
        ('PEAP client rejected success',r'We sent a success, but the client did not agree|Client rejected our response'),
        ('TLS verification failure',r'certificate verify failed|unknown ca|TLS.*fatal'),
    )
    for name,pattern in checks:
        print(name+': '+('yes' if re.search(pattern,server,re.I) else 'not detected'),flush=True)
    # Ordered timeline of fixed tokens only; covers inner and outer requests.
    timeline=[]
    for line in server.splitlines():
        m=re.search(r'\[(peap_lab_users|mschap|eap|reject|pap)\]\s*=\s*(ok|updated|noop|notfound|reject|fail|invalid|handled|userlock)\b',line)
        if m:
            timeline.append('module '+m.group(1)+' = '+m.group(2))
        m=re.search(r'Found Auth-Type = (EAP|MS-CHAP|MSCHAP|Reject|Accept|PAP)\b',line,re.I)
        if m:
            timeline.append('Auth-Type '+m.group(1))
        m=re.search(r'Got tunneled reply(?: RADIUS)? code (2|3|11)\b',line)
        if m:
            timeline.append('Inner reply '+{'2':'Accept','3':'Reject','11':'Challenge'}[m.group(1)])
        m=re.search(r'(?:Found &control:EAP-Type =|Using default_eap_type =)\s*(peap|mschapv2|tls|md5)\b',line,re.I)
        if m:
            timeline.append('Selected EAP '+m.group(1).lower())
    print('Module timeline: '+(' -> '.join(timeline[-80:]) if timeline else 'not detected'),flush=True)
    for name,pattern in (
        ('Client negotiated PEAP',r'EAP-PEAP|EAP method.*PEAP'),
        ('Client negotiated MSCHAPv2',r'EAP-MSCHAPV2|EAP method.*MSCHAPV2'),
        ('Client TLS verification error',r'certificate verify failed|certificate verification failed|CTRL-EVENT-EAP-TLS-CERT-ERROR'),
        ('Client MSCHAP response derivation failed',r'Failed to derive response|Failed to derive.*MSCHAP|Failed to generate NT-Response'),
        ('Client crypto error',r'MD4.*(?:fail|unsupported)|DES.*(?:fail|unsupported)|digital envelope routines|unsupported algorithm|EVP.*(?:fail|error)'),
        ('Client received EAP failure',r'EAP-Failure|CTRL-EVENT-EAP-FAILURE'),
    ):
        print(name+': '+('yes' if re.search(pattern,client,re.I) else 'not detected'),flush=True)

def probe(top,dns,user,password,expected,log,daemon,label,env):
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
                     stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=15,env=env)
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
    verified=bool(re.search(r'Client is using MS-CHAPv2',server,re.I))
    bad_password=bool(re.search(r'MS-CHAP2-Response is incorrect|MSCHAP Failure',server,re.I))
    if expected=='accept':
        passed=p.returncode==0 and success and accepted and not rejected and inner and verified
    else:
        passed=p.returncode!=0 and failure and rejected and not accepted and 'timed out' not in out.lower()
    if label=='Wrong password':
        passed=passed and verified and bad_password
    print(f'{label}: {"PASS" if passed else "FAIL"} (accept={accepted}, reject={rejected}, inner_mschap={inner}, password_check={verified}, client_exit={p.returncode})',flush=True)
    if not passed:
        diagnostics(server,out)
    return passed

def main():
    os.umask(0o077)
    if len(sys.argv) not in (2,3) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}',sys.argv[1]):
        raise ValueError('Expected test server DNS name')
    mode=sys.argv[2] if len(sys.argv)==3 else 'system'
    if mode not in ('system','legacy'):
        raise ValueError('Invalid crypto mode')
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
        if mode=='legacy':
            env=crypto_environment(top)
        else:
            # Use the image's packaged OpenSSL policy, not inherited overrides.
            env=dict(os.environ)
            env.pop('OPENSSL_CONF',None)
            env.pop('OPENSSL_MODULES',None)
            print('PEAP lab crypto mode: system (no additional provider configuration)',flush=True)
        conf=check['prepare_config'](top,chain,key,roots,gid)
        userfile=conf/'mods-config/files/peap-lab'
        check['write'](userfile,f'"{USER}" Cleartext-Password := "{password}"\n'.encode('ascii'),gid)
        check['write'](conf/'mods-enabled/peap_lab_users',USERS.replace('USER_FILE',str(userfile)).encode(),gid)
        check['write'](conf/'mods-enabled/eap',EAP.replace('CERT_DIR',str(conf/'freeradiusui-eap')).encode(),gid)
        check['write'](conf/'sites-enabled/freeradiusui_peap_inner',INNER.encode(),gid)
        p=subprocess.run(['freeradius','-XC','-d',str(conf)],stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20,env=env)
        if p.returncode!=0:
            print('PEAP lab syntax: FAIL (details suppressed)',flush=True)
            return 1
        print('PEAP lab syntax: OK',flush=True)
        log=top/'radius-debug.log'
        with log.open('wb') as f:
            daemon=subprocess.Popen(['stdbuf','-oL','-eL','freeradius','-X','-d',str(conf)],
                stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,env=env)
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
                if not probe(top,sys.argv[1],user,pw,expected,log,daemon,label,env):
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
