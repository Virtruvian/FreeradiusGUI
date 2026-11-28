"""Public certificate inventory only. Import does not grant trust or activate EAP."""
import base64
import binascii
import re
from datetime import datetime, timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from fastapi import HTTPException
from pydantic import BaseModel, Field

MAX_BYTES=262144
MAX_CERTS=16
PEM=re.compile(rb'-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----')
class CertificateInput(BaseModel):
    name: str = Field(max_length=80)
    data: str = Field(max_length=350000)

class CertificateRename(BaseModel):
    name: str = Field(max_length=80)

def init_certificates(conn):
    conn.execute('''CREATE TABLE IF NOT EXISTS certificate_bundles (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL UNIQUE COLLATE NOCASE,
        pem TEXT NOT NULL,
        created_at TEXT NOT NULL
    )''')

def label(name):
    name=name.strip()
    if not name or any(ord(c)<32 or ord(c)==127 for c in name):
        raise HTTPException(422,'Naam verplicht; geen besturingstekens.')
    return name

def parse(data):
    if not data or len(data)>MAX_BYTES:
        raise ValueError('Certificate size')
    if data.lstrip().startswith(b'-----'):
        pos=0
        certs=[]
        for match in PEM.finditer(data):
            if data[pos:match.start()].strip() or len(certs)>=MAX_CERTS:
                raise ValueError('Unexpected PEM content')
            certs.append(x509.load_pem_x509_certificate(match.group()))
            pos=match.end()
        if not certs or data[pos:].strip():
            raise ValueError('Unexpected PEM content')
    else:
        cert=x509.load_der_x509_certificate(data)
        if cert.public_bytes(serialization.Encoding.DER)!=data:
            raise ValueError('Unexpected DER content')
        certs=[cert]
    ids=[c.fingerprint(hashes.SHA256()) for c in certs]
    if len(set(ids))!=len(ids):
        raise ValueError('Duplicate certificates')
    return certs

def decode_input(data):
    try:
        certs=parse(base64.b64decode(data,validate=True))
        return ''.join(c.public_bytes(serialization.Encoding.PEM).decode('ascii') for c in certs)
    except (ValueError,TypeError,binascii.Error):
        raise HTTPException(422,'Alleen geldige publieke PEM/DER-certificaten (max 16, 256 KiB). Geen privésleutels of PFX.') from None

def metadata(c,now):
    try:
        bc=c.extensions.get_extension_for_class(x509.BasicConstraints).value
        ca=bc.ca
    except x509.ExtensionNotFound:
        ca=False
    start=c.not_valid_before_utc
    end=c.not_valid_after_utc
    return {'subject':c.subject.rfc4514_string(),'issuer':c.issuer.rfc4514_string(),
            'serial':format(c.serial_number,'X'),'sha256':c.fingerprint(hashes.SHA256()).hex().upper(),
            'is_ca':ca,'not_before':start.isoformat(),'not_after':end.isoformat(),
            'status':'not_yet_valid' if now<start else 'expired' if now>end else 'expiring' if (end-now).days<30 else 'current'}

def describe(row):
    certs=parse(row['pem'].encode('ascii'))
    links=[]
    for child,parent in zip(certs,certs[1:]):
        try:
            child.verify_directly_issued_by(parent)
            links.append(True)
        except Exception:
            # Unknown or unsupported signatures must never be shown as verified.
            links.append(False)
    return {'id':row['id'],'name':row['name'],'created_at':row['created_at'],
            'certificates':[metadata(c,datetime.now(timezone.utc)) for c in certs],
            'chain_links':links}

def add(conn,item):
    pem=decode_input(item.data)
    # Reject unsupported or malformed extension metadata before persistence.
    try:
        for c in parse(pem.encode('ascii')):
            metadata(c,datetime.now(timezone.utc))
    except Exception:
        raise HTTPException(422,'Certificaatmetadata kan niet veilig worden gelezen.') from None
    ident=conn.execute('INSERT INTO certificate_bundles(name,pem,created_at) VALUES(?,?,?)',
        (label(item.name),pem,datetime.now(timezone.utc).isoformat(timespec='seconds'))).lastrowid
    return describe(conn.execute('SELECT * FROM certificate_bundles WHERE id=?',(ident,)).fetchone())
