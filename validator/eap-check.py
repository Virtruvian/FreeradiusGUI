"""Syntax-only EAP lab. Never start a daemon or accept user-provided directives."""
import grp
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.x509.oid import ExtendedKeyUsageOID

BASE=Path('/etc/freeradius/3.0')
RAM=Path('/run/freeradiusui-eap-check')
PEM=re.compile(r'-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n')
KEY=re.compile(r'-----BEGIN PRIVATE KEY-----\n[A-Za-z0-9+/=\n]+-----END PRIVATE KEY-----\n')

# A fixed template for FreeRADIUS 3.2.x; not accepted as input.
EAP='''eap {
    default_eap_type = tls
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
    tls {
        tls = tls-common
        virtual_server = freeradiusui_eap_deny
    }
}
'''
DENY='''server freeradiusui_eap_deny {
    authorize {
        reject
    }
}
'''

def certs(value):
    if not isinstance(value,str) or len(value)>262144:
        raise ValueError('Invalid certificate material')
    blocks=PEM.findall(value)
    if not 1<=len(blocks)<=16 or ''.join(blocks)!=value:
        raise ValueError('Invalid PEM')
    result=[x509.load_pem_x509_certificate(x.encode('ascii')) for x in blocks]
    if len({c.fingerprint(hashes.SHA256()) for c in result})!=len(result):
        raise ValueError('Repeated certificate')
    now=datetime.now(timezone.utc)
    if any(not c.not_valid_before_utc<=now<=c.not_valid_after_utc for c in result):
        raise ValueError('Invalid validity period')
    return result

def is_ca(c):
    try:return c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:return False

def material(request):
    if set(request)!={'action','server_chain','private_key','roots'} or request['action']!='eap_tls_check':
        raise ValueError('Invalid request')
    chain=certs(request['server_chain'])
    leaf=chain[0]
    if is_ca(leaf) or ExtendedKeyUsageOID.SERVER_AUTH not in leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
        raise ValueError('Invalid server cert')
    for child,parent in zip(chain,chain[1:]):
        if not is_ca(parent):raise ValueError('Invalid issuer')
        child.verify_directly_issued_by(parent)
    raw=request['private_key']
    if not isinstance(raw,str) or len(raw)>32768 or not KEY.fullmatch(raw):
        raise ValueError('Invalid key')
    key=serialization.load_pem_private_key(raw.encode('ascii'),None)
    if not ((isinstance(key,rsa.RSAPrivateKey) and 2048<=key.key_size<=8192) or
            (isinstance(key,ec.EllipticCurvePrivateKey) and isinstance(key.curve,(ec.SECP256R1,ec.SECP384R1,ec.SECP521R1)))):
        raise ValueError('Invalid key type')
    def spki(k):return k.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    if spki(key.public_key())!=spki(leaf.public_key()):raise ValueError('Mismatch')
    if not isinstance(request['roots'],list) or not 1<=len(request['roots'])<=8:
        raise ValueError('Invalid roots')
    roots=[]
    for value in request['roots']:
        parsed=certs(value)
        if len(parsed)!=1 or not is_ca(parsed[0]):raise ValueError('Invalid root')
        c=parsed[0]
        c.verify_directly_issued_by(c)
        try:
            if not c.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign:raise ValueError('Invalid root usage')
        except x509.ExtensionNotFound:pass
        roots.append(c)
    if len({c.fingerprint(hashes.SHA256()) for c in roots})!=len(roots):raise ValueError('Repeated root')
    def pem(items):return b''.join(c.public_bytes(serialization.Encoding.PEM) for c in items)
    return pem(chain), key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()),pem(roots)

def write(path,data,gid):
    if path.is_symlink():path.unlink()
    path.write_bytes(data)
    os.chown(path,0,gid)
    os.chmod(path,0o640)

def validate(request):
    try:
        chain,key,roots=material(request)
    except Exception:
        return 'invalid'
    gid=grp.getgrnam('freerad').gr_gid
    # Require the dedicated tmpfs; do not fall back to a persistent layer.
    if not RAM.is_mount():return 'error'
    try:
        with tempfile.TemporaryDirectory(prefix='check-',dir=RAM) as tmp:
            top=Path(tmp)
            os.chown(top,0,gid)
            top.chmod(0o750)
            conf=top/'raddb'
            shutil.copytree(BASE,conf,symlinks=True)
            for path in [conf,*conf.rglob('*')]:
                if not path.is_symlink():
                    os.chown(path,0,gid)
                    if path.is_dir():path.chmod(0o750)
            radius=conf/'radiusd.conf'
            content,n=re.subn(r'(?m)^\s*raddbdir\s*=.*$',lambda _: 'raddbdir = '+str(conf),radius.read_text())
            if n!=1:return 'error'
            write(radius,content.encode(),gid)
            certdir=conf/'freeradiusui-eap'
            certdir.mkdir(mode=0o750)
            os.chown(certdir,0,gid)
            certdir.chmod(0o750)
            for name,data in [('server.pem',chain),('server.key',key),('roots.pem',roots)]:
                write(certdir/name,data,gid)
            write(conf/'mods-enabled/eap',EAP.replace('CERT_DIR',str(certdir)).encode(),gid)
            write(conf/'sites-enabled/freeradiusui_eap_deny',DENY.encode(),gid)
            # Do not use any candidate clients or users from previous checks.
            write(conf/'clients.conf',b'client lab {\n ipaddr = 127.0.0.1\n secret = SyntheticSyntaxOnly2026\n require_message_authenticator = yes\n limit_proxy_state = yes\n}\n',gid)
            write(conf/'mods-config/files/authorize',b'# No users in syntax lab\n',gid)
            p=subprocess.run(['freeradius','-XC','-d',str(conf)],stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
            return 'valid' if p.returncode==0 else 'invalid'
    except (OSError,ValueError,subprocess.SubprocessError):
        return 'error'
