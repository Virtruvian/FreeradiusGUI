"""Import and encrypt server identity material; never expose keys via HTTP."""
import base64
import os
import re
import stat
import tempfile
from pathlib import Path
from datetime import datetime, timezone
from typing import Literal
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives.serialization import pkcs12
from fastapi import HTTPException
from pydantic import BaseModel, Field, SecretStr
import certificates

KEY_FILE=Path('/keys/identity.key')
MAX_BYTES=262144
KEY_PEM=re.compile(rb'\s*-----BEGIN (PRIVATE KEY|ENCRYPTED PRIVATE KEY|RSA PRIVATE KEY|EC PRIVATE KEY)-----\r?\n[ A-Za-z0-9+/=,:.\r\n-]+-----END \1-----\s*')

class IdentityInput(BaseModel):
    name: str = Field(max_length=80)
    format: Literal['pkcs12','pem']
    data: SecretStr = Field(max_length=350000)
    key: SecretStr = Field(default=SecretStr(''),max_length=350000)
    password: SecretStr = Field(default=SecretStr(''),max_length=1024)

def init_identities(conn):
    conn.execute('''CREATE TABLE IF NOT EXISTS server_identities (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL UNIQUE COLLATE NOCASE,
        pem TEXT NOT NULL,
        encrypted_key BLOB NOT NULL,
        created_at TEXT NOT NULL
    )''')

def vault(conn,create=False):
    # Caller serializes imports using BEGIN IMMEDIATE.
    try:
        try:
            fd=os.open(KEY_FILE,os.O_RDONLY|os.O_NOFOLLOW)
        except FileNotFoundError:
            if (not create or conn.execute('SELECT 1 FROM server_identities LIMIT 1').fetchone()
                    or conn.execute('SELECT 1 FROM csr_requests LIMIT 1').fetchone()
                    or conn.execute("SELECT 1 FROM config_versions WHERE json_extract(payload,'$.schema')=2 LIMIT 1").fetchone()):
                raise ValueError('Missing encryption key')
            fd,tmp=tempfile.mkstemp(prefix='.identity.',dir=KEY_FILE.parent)
            try:
                with os.fdopen(fd,'wb') as f:
                    f.write(Fernet.generate_key())
                    f.flush()
                    os.fsync(f.fileno())
                try:
                    os.link(tmp,KEY_FILE)
                except FileExistsError:
                    pass
                dfd=os.open(KEY_FILE.parent,os.O_DIRECTORY|os.O_RDONLY)
                try: os.fsync(dfd)
                finally: os.close(dfd)
            finally:
                os.unlink(tmp)
            fd=os.open(KEY_FILE,os.O_RDONLY|os.O_NOFOLLOW)
        with os.fdopen(fd,'rb') as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077 or st.st_uid!=os.geteuid():
                raise ValueError('Unsafe encryption key permissions')
            key=f.read(128)
        return Fernet(key)
    except (OSError,ValueError):
        raise HTTPException(503,'Sleutelkluis niet beschikbaar. Controleer het sleutelvolume; maak geen nieuwe sleutel bij bestaande identiteiten.') from None

def decode(value):
    raw=base64.b64decode(value.get_secret_value(),validate=True)
    if not raw or len(raw)>MAX_BYTES:
        raise ValueError('Invalid input length')
    return raw

def spki(key):
    return key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)

def ordered_chain(leaf,rest):
    result=[leaf]
    remaining=list(rest)
    if len(remaining)>=16:
        raise ValueError('Too many certificates')
    fps=[c.fingerprint(hashes.SHA256()) for c in [leaf]+remaining]
    if len(fps)!=len(set(fps)):
        raise ValueError('Duplicate certificates')
    while remaining:
        matches=[]
        for c in remaining:
            try:
                if not c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                    continue
                result[-1].verify_directly_issued_by(c)
                matches.append(c)
            except Exception:
                continue
        if len(matches)!=1:
            raise ValueError('Ambiguous or unrelated chain')
        result.append(matches[0])
        remaining.remove(matches[0])
    return result

def import_material(item):
    password=item.password.get_secret_value().encode('utf-8') or None
    data=decode(item.data)
    if item.format=='pkcs12':
        if item.key.get_secret_value():
            raise ValueError('Unexpected key')
        key,leaf,rest=pkcs12.load_key_and_certificates(data,password)
        if key is None or leaf is None:
            raise ValueError('Missing key or certificate')
    else:
        chain=certificates.parse(data)
        leaf,rest=chain[0],chain[1:]
        raw=decode(item.key)
        if not KEY_PEM.fullmatch(raw) or raw.count(b'-----BEGIN ')!=1 or raw.count(b'-----END ')!=1:
            raise ValueError('Expected exactly one PEM private key')
        key=serialization.load_pem_private_key(raw,password)
    if not ((isinstance(key,rsa.RSAPrivateKey) and 2048<=key.key_size<=8192) or
            (isinstance(key,ec.EllipticCurvePrivateKey) and isinstance(key.curve,(ec.SECP256R1,ec.SECP384R1,ec.SECP521R1)))):
        raise ValueError('Unsupported key')
    if spki(key.public_key())!=spki(leaf.public_key()):
        raise ValueError('Key mismatch')
    if certificates.metadata(leaf,datetime.now(timezone.utc))['is_ca']:
        raise ValueError('CA private keys are forbidden')
    try:
        eku=leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if x509.oid.ExtendedKeyUsageOID.SERVER_AUTH not in eku:
            raise ValueError('Missing server authentication EKU')
    except x509.ExtensionNotFound:
        pass
    chain=ordered_chain(leaf,rest or [])
    for c in chain:
        certificates.metadata(c,datetime.now(timezone.utc))
    pem=''.join(c.public_bytes(serialization.Encoding.PEM).decode('ascii') for c in chain)
    if len(pem.encode('ascii'))>MAX_BYTES:
        raise ValueError('Chain too large')
    rawkey=key.private_bytes(serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
    return pem,rawkey

def describe(row):
    result=certificates.describe(row)
    result['has_private_key']=True
    return result

def add(conn,item):
    try:
        pem,key=import_material(item)
    except (ValueError,TypeError,UnsupportedAlgorithm,x509.DuplicateExtension):
        raise HTTPException(422,'Import mislukt. Controleer bestand, wachtwoord, sleutelmatch, servercertificaat en keten. Geen CA-privésleutels toegestaan.') from None
    label=certificates.label(item.name)
    encrypted=vault(conn,create=True).encrypt(key)
    ident=conn.execute('INSERT INTO server_identities(name,pem,encrypted_key,created_at) VALUES(?,?,?,?)',
        (label,pem,encrypted,datetime.now(timezone.utc).isoformat(timespec='seconds'))).lastrowid
    return describe(conn.execute('SELECT id,name,pem,created_at FROM server_identities WHERE id=?',(ident,)).fetchone())
