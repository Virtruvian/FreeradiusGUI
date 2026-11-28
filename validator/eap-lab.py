"""Disposable, loopback-only functional EAP-TLS lab; never called by the UI."""
import grp
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
import time

check=runpy.run_path('/usr/local/bin/eap-check.py')
RAM=check['RAM']
policy=runpy.run_path('/usr/local/bin/eap-policy.py')
FIXTURES=Path('/lab-fixtures')
SECRET='SyntheticSyntaxOnly2026'
# This fixed allowlist exists only in the throwaway lab.
POLICY='''server freeradiusui_eap_deny {
    authorize {
        if (&User-Name == "freeradiusui-lab-client" && &TLS-Client-Cert-Common-Name == "freeradiusui-lab-client") {
            update control {
                &Auth-Type := Accept
            }
        }
        else {
            update control {
                &Auth-Type := Reject
            }
        }
    }
}
'''


def diagnostics(server,client):
    # Fixed labels only: never print matched text, packet dumps, keys or secrets.
    checks=[
        ('server: EAP-TLS module reached',server,r'\beap_tls\s*:'),
        ('server: client certificate received',server,r'TLS-Client-Cert-(?:Subject|Common-Name|Serial)'),
        ('server: expected client CN assigned',server,r'TLS-Client-Cert-Common-Name\s*(?::=|=)\s*"?freeradiusui-lab-client\b'),
        ('server: client CN in session-state',server,r'session-state:TLS-Client-Cert-Common-Name'),
        ('server: certificate authorization virtual server reached',server,r'(?:virtual server|server|Virtual server)\s+["\x27]?freeradiusui_eap_deny\b'),
        ('server: lab identity/CN condition true',server,r'if\s*\([^\n]*TLS-Client-Cert-Common-Name[^\n]*\)\s*->\s*TRUE'),
        ('server: lab identity/CN condition false',server,r'if\s*\([^\n]*TLS-Client-Cert-Common-Name[^\n]*\)\s*->\s*FALSE'),
        ('server: explicit policy reject',server,r'\[reject\]\s*=\s*reject'),
        ('server: virtual server rejected certificate',server,r'Certificate rejected by the virtual server'),
        ('server: missing Auth-Type',server,r'No Auth-Type found'),
        ('server: explicit Accept Auth-Type',server,r'Auth-Type\s*(?::=|=)\s*Accept\b'),
        ('server: certificate verification failure',server,r'certificate verify failed|certificate verification failed|verify error|unable to get (?:local )?issuer certificate|self.signed certificate|unknown ca|certificate has expired|unsupported certificate purpose'),
        ('server: TLS alert',server,r'TLS.*(?:alert|fatal)|SSL.*(?:alert|fatal)'),
        ('server: TLS handshake completed',server,r'Handshake is finished|TLS session established|SSL negotiation finished successfully'),
        ('server: username filter rejection',server,r'filter_username[^\n]*(?:reject|invalid)|User-Name[^\n]*(?:not allowed|invalid)'),
        ('client: server certificate verification failure',client,r'certificate verification failed|certificate verify failed|unable to get (?:local )?issuer certificate|unknown ca|self.signed certificate|certificate has expired|CTRL-EVENT-EAP-TLS-CERT-ERROR'),
        ('client: server DNS name mismatch',client,r'domain(?:_match| match| name)[^\n]*(?:mismatch|not match|failed|failure)|(?:domain|hostname)[^\n]*does not match|no matching (?:subjectAltName|DNS name)'),
        ('client: TLS alert',client,r'TLS.*(?:alert|fatal)|SSL.*(?:alert|fatal)'),
        ('client: certificate or private key load error',client,r'failed to (?:load|read|set|configure)[^\n]*(?:certificate|private key)|private key[^\n]*(?:failed|error|mismatch)'),
    ]
    print('===== FILTERED EAP DIAGNOSTICS (indicators, not definitive causes) =====',flush=True)
    for label,source,pattern in checks:
        print(label+': '+('yes' if re.search(pattern,source,re.IGNORECASE) else 'not detected'),flush=True)

def probe(top,server_name,identity,cert,expected,log,daemon,label,check_vlan=False,expected_vlan=None):
    config=top/'supplicant.conf'
    config.write_text('network={\n'
        '    key_mgmt=WPA-EAP\n'
        '    eap=TLS\n'
        f'    identity="{identity}"\n'
        f'    ca_cert="{FIXTURES}/server-root.crt"\n'
        f'    domain_match="{server_name}"\n'
        f'    client_cert="{FIXTURES}/{cert}.crt"\n'
        f'    private_key="{FIXTURES}/{cert}.key"\n'
        '    phase1="tls_disable_tlsv1_3=1"\n'
        '}\n',encoding='ascii')
    offset=log.stat().st_size
    p=subprocess.run(['eapol_test','-c',str(config),'-a','127.0.0.1','-p','1812','-s',SECRET,'-t','10'],
                     stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=15)
    out=p.stdout.decode('utf-8','replace')
    with log.open('rb') as f:
        f.seek(offset)
        server=f.read().decode('utf-8','replace')
    # Require the actual server response, not simply a nonzero client exit.
    if daemon.poll() is not None:raise RuntimeError('Daemon stopped')
    accepted=bool(re.search(r'\bSent Access-Accept\b',server))
    rejected=bool(re.search(r'\bSent Access-Reject\b',server))
    success=bool(re.search(r'(?m)^SUCCESS\s*$',out))
    failure=bool(re.search(r'(?m)^FAILURE\s*$',out))
    if expected=='accept':
        passed=p.returncode==0 and success and accepted and not rejected
    else:
        passed=p.returncode!=0 and failure and rejected and not accepted and 'timed out' not in out.lower()
    if check_vlan:
        vlan_ok=policy['final_vlan_matches'](server,expected_vlan,expected)
        print('Final reply VLAN attributes: '+('OK' if vlan_ok else 'FAIL')+' (expected '+(str(expected_vlan) if expected_vlan is not None else 'none')+')',flush=True)
        if not vlan_ok:
            policy['vlan_diagnostics'](server)
        passed=passed and vlan_ok
    print(label+': '+('PASS' if passed else 'FAIL')+
          f' (client_exit={p.returncode}, accept={accepted}, reject={rejected}, success={success}, failure={failure})',flush=True)
    if not passed:
        diagnostics(server,out)
    return passed

def main():
    os.umask(0o077)
    if len(sys.argv) not in (2,3) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}',sys.argv[1]):
        raise ValueError('Expected test server DNS name')
    if not RAM.is_mount():
        raise ValueError('Dedicated tmpfs required')
    if set(os.listdir('/sys/class/net'))!={'lo'}:
        raise ValueError('Network isolation required')
    raw=sys.stdin.buffer.read(1024*1024+1)
    if len(raw)>1024*1024:raise ValueError('Oversized material')
    request=json.loads(raw)
    policy_mode=len(sys.argv)==3
    expected_vlan=None
    positive='accept'
    if policy_mode:
        if not isinstance(request,dict) or set(request)!={'material','rules'}:
            raise ValueError('Expected typed policy envelope')
        if sys.argv[2]=='deny':
            positive='reject'
        elif re.fullmatch(r'[0-9]{1,4}',sys.argv[2]) and 1<=int(sys.argv[2])<=4094:
            expected_vlan=int(sys.argv[2])
        else:
            raise ValueError('Expected VLAN or deny')
        rendered=policy['render'](request['rules'])
        request=request['material']
    else:
        rendered=POLICY
    chain,key,roots=check['material'](request)
    gid=grp.getgrnam('freerad').gr_gid
    for name in ('server-root.crt','allowed.crt','allowed.key','denied.crt','denied.key','untrusted.crt','untrusted.key'):
        if not (FIXTURES/name).is_file():raise ValueError('Missing lab fixture')
    with tempfile.TemporaryDirectory(prefix='functional-',dir=RAM) as tmp:
        top=Path(tmp)
        conf=check['prepare_config'](top,chain,key,roots,gid)
        check['write'](conf/'sites-enabled/freeradiusui_eap_deny',rendered.encode(),gid)
        p=subprocess.run(['freeradius','-XC','-d',str(conf)],stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
        if p.returncode!=0:
            print('Functional lab configuration: FAIL (details suppressed)',flush=True)
            return 1
        print('Functional lab configuration: OK',flush=True)
        log=top/'radius-debug.log'
        with log.open('wb') as f:
            daemon=subprocess.Popen(['stdbuf','-oL','-eL','freeradius','-X','-d',str(conf)],
                stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT)
        try:
            for _ in range(50):
                if daemon.poll() is not None:raise RuntimeError('Daemon startup failed')
                if b'Ready to process requests' in log.read_bytes():break
                time.sleep(.2)
            else:raise RuntimeError('Daemon startup timed out')
            tests=[
                ('freeradiusui-lab-client','allowed',positive,'Trusted client / configured decision'),
                ('freeradiusui-lab-other','allowed','reject','Wrong claimed identity'),
                ('freeradiusui-lab-denied','denied','reject','Trusted but not authorized client'),
                ('freeradiusui-lab-client','untrusted','reject','Untrusted client certificate'),
                ('freeradiusui-lab-client','allowed',positive,'Repeat configured decision after denials'),
            ]
            for identity,cert,expected,label in tests:
                if not probe(top,sys.argv[1],identity,cert,expected,log,daemon,label,policy_mode,expected_vlan if expected=='accept' else None):return 1
            print('EAP-TLS functional lab: PASS',flush=True)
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
        print('EAP-TLS lab failed (details suppressed)',file=sys.stderr,flush=True)
        raise SystemExit(1)
