"""Host-admin invoked, loopback-only test against the running RADIUS daemon."""
import hashlib
import hmac
import io
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading

RAM=Path('/run/freeradiusui-eap-check')
HEALTH=Path('/run/freeradiusui/health-secret')
NAMES={'server-root.crt','allowed.crt','allowed.key','denied.crt','denied.key','untrusted.crt','untrusted.key'}
MAX=256*1024

def fixtures(top):
    data=sys.stdin.buffer.read(MAX+1)
    if len(data)>MAX:
        raise ValueError('Oversized fixtures')
    seen=set()
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:') as archive:
        for member in archive:
            if member.name not in NAMES or member.name in seen or not member.isfile() or not 1<=member.size<=32768:
                raise ValueError('Invalid fixture')
            with archive.extractfile(member) as f:
                (top/member.name).write_bytes(f.read())
            seen.add(member.name)
    if seen!=NAMES:
        raise ValueError('Incomplete fixtures')

def packet(raw):
    if len(raw)<20 or int.from_bytes(raw[2:4],'big')!=len(raw):
        raise ValueError('Invalid packet length')
    attrs=[]
    pos=20
    while pos<len(raw):
        if pos+2>len(raw) or raw[pos+1]<2 or pos+raw[pos+1]>len(raw):
            raise ValueError('Invalid attribute length')
        end=pos+raw[pos+1]
        attrs.append((raw[pos],raw[pos+2:end]))
        pos=end
    return raw[0],raw[1],attrs

def vlan_matches(attrs,expected):
    found={}
    for typ,val in attrs:
        if typ not in (64,65,81):
            continue
        if typ in found or not val:
            return False
        if typ in (64,65):
            if len(val)!=4 or val[0]>31:
                return False
            tag,value=val[0],int.from_bytes(val[1:],'big')
        else:
            tag,value=(val[0],val[1:]) if val[0]<=31 else (0,val)
        found[typ]=(tag,value)
    if expected is None:
        return not found
    return (set(found)=={64,65,81} and len({v[0] for v in found.values()})==1 and
            found[64][1]==13 and found[65][1]==6 and found[81][1]==str(expected).encode('ascii'))

def relay(front,back,secret,stop,replies,errors):
    # Transparent one-client UDP relay. Verify the response authenticator
    # against the matching Access-Request before counting any final reply.
    pending={}
    try:
        while not stop.is_set():
            readable,_,_=select.select([front,back],[],[],.1)
            if front in readable:
                data,peer=front.recvfrom(65535)
                if peer[0]!='127.0.0.1':
                    raise ValueError('Non-loopback source')
                code,ident,_=packet(data)
                if code!=1:
                    raise ValueError('Unexpected request')
                pending[ident]=(peer,data[4:20])
                back.send(data)
            if back in readable:
                data=back.recv(65535)
                code,ident,attrs=packet(data)
                if ident not in pending or code not in (2,3,11):
                    raise ValueError('Unexpected reply')
                peer,auth=pending[ident]
                expected=hashlib.md5(data[:4]+auth+data[20:]+secret).digest()
                if not hmac.compare_digest(expected,data[4:20]):
                    raise ValueError('Bad response authenticator')
                if code in (2,3):
                    replies.append((code,attrs))
                front.sendto(data,peer)
    except Exception:
        errors.append(True)

def probe(top,server_dns,secret,identity,cert,expected,label):
    config=top/'supplicant.conf'
    config.write_text('network={\n'
        '    key_mgmt=WPA-EAP\n'
        '    eap=TLS\n'
        f'    identity="{identity}"\n'
        f'    ca_cert="{top}/server-root.crt"\n'
        f'    domain_match="{server_dns}"\n'
        f'    client_cert="{top}/{cert}.crt"\n'
        f'    private_key="{top}/{cert}.key"\n'
        '    phase1="tls_disable_tlsv1_3=1"\n'
        '}\n',encoding='ascii')
    stop=threading.Event()
    replies=[]
    errors=[]
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as front, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as back:
        front.bind(('127.0.0.1',0))
        back.bind(('127.0.0.1',0))
        back.connect(('127.0.0.1',1812))
        worker=threading.Thread(target=relay,args=(front,back,secret,stop,replies,errors),daemon=True)
        worker.start()
        try:
            p=subprocess.run(['eapol_test','-c',str(config),'-a','127.0.0.1',
                '-p',str(front.getsockname()[1]),'-s',secret.decode('ascii'),'-t','10'],
                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=15)
        finally:
            stop.set()
            worker.join(timeout=2)
    out=p.stdout.decode('utf-8','replace')
    desired=2 if expected is not None else 3
    reply_ok=bool(replies) and not errors and all(code==desired for code,_ in replies)
    vlan_ok=reply_ok and all(vlan_matches(attrs,expected) for _,attrs in replies)
    success=bool(re.search(r'(?m)^SUCCESS\s*$',out))
    failure=bool(re.search(r'(?m)^FAILURE\s*$',out))
    client_ok=(p.returncode==0 and success and not failure) if desired==2 else (p.returncode!=0 and failure and not success and 'timed out' not in out.lower())
    passed=reply_ok and vlan_ok and client_ok
    print(f'{label}: {"PASS" if passed else "FAIL"} (authenticated replies={len(replies)}, accept={any(c==2 for c,_ in replies)}, reject={any(c==3 for c,_ in replies)}, VLAN check={vlan_ok}, client_exit={p.returncode}, relay_error={bool(errors)})',flush=True)
    return passed

def main():
    os.umask(0o077)
    if len(sys.argv)!=3 or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}',sys.argv[1]):
        raise ValueError('Invalid test arguments')
    expected=None if sys.argv[2]=='deny' else int(sys.argv[2])
    if expected is not None and not 1<=expected<=4094:
        raise ValueError('Invalid VLAN')
    if set(os.listdir('/sys/class/net'))!={'lo'} or not RAM.is_mount():
        raise ValueError('Isolated runtime and tmpfs required')
    secret=HEALTH.read_bytes().strip()
    if not re.fullmatch(rb'[a-f0-9]{64}',secret):
        raise ValueError('Invalid health client secret')
    with tempfile.TemporaryDirectory(prefix='active-probe-',dir=RAM) as tmp:
        top=Path(tmp)
        fixtures(top)
        tests=[
            ('freeradiusui-lab-client','allowed',expected,'Trusted client / configured decision'),
            ('freeradiusui-lab-other','allowed',None,'Wrong claimed identity'),
            ('freeradiusui-lab-denied','denied',None,'Trusted but not authorized client'),
            ('freeradiusui-lab-client','untrusted',None,'Untrusted certificate'),
            ('freeradiusui-lab-client','allowed',expected,'Repeat configured decision'),
        ]
        for identity,cert,vlan,label in tests:
            if not probe(top,sys.argv[1],secret,identity,cert,vlan,label):
                return 1
    print('Active EAP-TLS wire test: PASS',flush=True)
    return 0

def self_test():
    attrs=[(64,b'\x00\x00\x00\x0d'),(65,b'\x00\x00\x00\x06'),(81,b'\x00100')]
    assert vlan_matches(attrs,100)
    assert vlan_matches(attrs[:2]+[(81,b'100')],100)
    assert not vlan_matches(attrs,101)
    assert not vlan_matches(attrs,None)
    assert vlan_matches([],None)
    assert not vlan_matches(attrs+[(81,b'100')],100)
    assert not vlan_matches(attrs[:2]+[(81,b'\x01100')],100)
    raw=b'\x02\x01\x00\x1a'+bytes(16)+b'\x40\x06\x00\x00\x00\x0d'
    assert packet(raw)==(2,1,attrs[:1])
    try:packet(raw[:-1])
    except ValueError:pass
    else:raise AssertionError('Invalid packet accepted')
    print('Wire parser self-test: PASS')

if __name__=='__main__':
    try:
        if sys.argv[1:]==['--self-test']:
            self_test()
        else:
            raise SystemExit(main())
    except Exception:
        print('Active EAP test failed (details suppressed)',file=sys.stderr,flush=True)
        raise SystemExit(1)
