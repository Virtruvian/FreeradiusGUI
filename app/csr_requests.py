"""Pending server certificate requests; private keys never leave the backend."""
import base64
import re
from datetime import datetime, timezone
from typing import Literal
from cryptography import x509
from cryptography.fernet import InvalidToken
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from fastapi import HTTPException
from pydantic import BaseModel, Field
import certificates
import server_identities as si

class CSRInput(BaseModel):
    name: str = Field(max_length=80)
    common_name: str = Field(max_length=253)
    dns_names: list[str] = Field(default_factory=list,max_length=15)
    algorithm: Literal['rsa2048','rsa3072','rsa4096','ec256','ec384']='rsa3072'

class CompleteInput(BaseModel):
    data: str = Field(max_length=350000)

def init_requests(conn):
    conn.execute('''CREATE TABLE IF NOT EXISTS csr_requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE COLLATE NOCASE,
        csr TEXT NOT NULL,
        encrypted_key BLOB NOT NULL,
        algorithm TEXT NOT NULL,
        created_at TEXT NOT NULL
    )''')

def dns_name(value):
    name=value.strip().lower()
    parts=name.split('.')
    if len(name)>253 or len(parts)<2 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',p) for p in parts) or parts[-1].isdigit():
        raise HTTPException(422,'Gebruik een volledige ASCII DNS-naam, zonder wildcard of IP-adres.')
    return name

def describe(row):
    csr=x509.load_pem_x509_csr(row['csr'].encode('ascii'))
    return {'id':row['id'],'name':row['name'],'algorithm':row['algorithm'],
            'created_at':row['created_at'],
            'common_name':csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value,
            'dns_names':csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)}

def create(conn,item):
    name=certificates.label(item.name)
    cn=dns_name(item.common_name)
    if len(cn)>64:
        raise HTTPException(422,'Common Name maximaal 64 tekens.')
    names=list(dict.fromkeys([cn]+[dns_name(n) for n in item.dns_names]))
    if conn.execute('SELECT 1 FROM server_identities WHERE name=?',(name,)).fetchone():
        raise HTTPException(409,'Naam van serveridentiteit bestaat al.')
    if item.algorithm.startswith('rsa'):
        key=rsa.generate_private_key(public_exponent=65537,key_size=int(item.algorithm[3:]))
    else:
        key=ec.generate_private_key(ec.SECP256R1() if item.algorithm=='ec256' else ec.SECP384R1())
    csr=(x509.CertificateSigningRequestBuilder()
         .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,cn)]))
         .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]),critical=False)
         .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),critical=False)
         .sign(key,hashes.SHA256()))
    raw=key.private_bytes(serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
    encrypted=si.vault(conn,create=True).encrypt(raw)
    ident=conn.execute('INSERT INTO csr_requests(name,csr,encrypted_key,algorithm,created_at) VALUES(?,?,?,?,?)',
        (name,csr.public_bytes(serialization.Encoding.PEM).decode('ascii'),encrypted,item.algorithm,datetime.now(timezone.utc).isoformat(timespec='seconds'))).lastrowid
    return describe(conn.execute('SELECT * FROM csr_requests WHERE id=?',(ident,)).fetchone())

def complete(conn,ident,item):
    row=conn.execute('SELECT * FROM csr_requests WHERE id=?',(ident,)).fetchone()
    if row is None:
        raise HTTPException(404,'Certificaataanvraag niet gevonden.')
    try:
        raw=si.vault(conn).decrypt(row['encrypted_key'])
        key=serialization.load_der_private_key(raw,password=None)
    except (InvalidToken,ValueError,TypeError):
        raise HTTPException(503,'Opgeslagen privésleutel kan niet worden ontsleuteld.') from None
    try:
        csr=x509.load_pem_x509_csr(row['csr'].encode('ascii'))
        if not csr.is_signature_valid or si.spki(csr.public_key())!=si.spki(key.public_key()):
            raise ValueError('CSR mismatch')
        leaf=certificates.parse(base64.b64decode(item.data,validate=True))[0]
        requested=set(describe(row)['dns_names'])
        actual={n.lower() for n in leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)}
        if not requested.issubset(actual):
            raise ValueError('Requested DNS names missing')
        if ExtendedKeyUsageOID.SERVER_AUTH not in leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
            raise ValueError('Server authentication EKU missing')
        rawpem=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
    except (ValueError,TypeError,x509.ExtensionNotFound,x509.DuplicateExtension):
        raise HTTPException(422,'Certificaat moet de aangevraagde DNS-namen en serverAuth bevatten.') from None
    result=si.add(conn,si.IdentityInput(name=row['name'],format='pem',data=item.data,key=base64.b64encode(rawpem).decode('ascii')))
    conn.execute('DELETE FROM csr_requests WHERE id=?',(ident,))
    return result
