"""EAP-TLS draft profiles. No runtime configuration or trust installation."""
from datetime import datetime, timezone
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID
from cryptography.hazmat.primitives import serialization
from cryptography.fernet import InvalidToken
from fastapi import HTTPException
from pydantic import BaseModel, Field
import certificates
import server_identities as si

class ProfileInput(BaseModel):
    name: str = Field(max_length=80)
    identity_id: int = Field(gt=0)
    ca_ids: list[int] = Field(min_length=1,max_length=8)

def init_profiles(conn):
    conn.execute('''CREATE TABLE IF NOT EXISTS eap_profiles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE COLLATE NOCASE,
        identity_id INTEGER NOT NULL REFERENCES server_identities(id) ON DELETE RESTRICT
    )''')
    conn.execute('''CREATE TABLE IF NOT EXISTS eap_profile_cas (
        profile_id INTEGER NOT NULL REFERENCES eap_profiles(id) ON DELETE CASCADE,
        ca_id INTEGER NOT NULL REFERENCES certificate_bundles(id) ON DELETE RESTRICT,
        PRIMARY KEY(profile_id,ca_id)
    )''')

def current(c):
    return c.not_valid_before_utc <= datetime.now(timezone.utc) <= c.not_valid_after_utc

def root_eligible(row):
    try:
        chain=certificates.parse(row['pem'].encode('ascii'))
        if len(chain)!=1: return False
        cert=chain[0]
        if not current(cert) or not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            return False
        try:
            if not cert.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign:
                return False
        except x509.ExtensionNotFound:
            pass
        cert.verify_directly_issued_by(cert)
        return True
    except Exception:
        return False

def identity_eligible(row):
    try:
        chain=certificates.parse(row['pem'].encode('ascii'))
        leaf=chain[0]
        return (all(current(c) for c in chain) and
                not certificates.metadata(leaf,datetime.now(timezone.utc))['is_ca'] and
                ExtendedKeyUsageOID.SERVER_AUTH in leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
    except Exception:
        return False

def options(conn):
    identities=[]
    for row in conn.execute('SELECT id,name,pem,created_at FROM server_identities ORDER BY name'):
        info=si.describe(row)
        identities.append({'id':row['id'],'name':row['name'],'subject':info['certificates'][0]['subject'],
                           'eligible':identity_eligible(row)})
    roots=[]
    for row in conn.execute('SELECT * FROM certificate_bundles ORDER BY name'):
        info=certificates.describe(row)
        roots.append({'id':row['id'],'name':row['name'],'subject':info['certificates'][0]['subject'],
                      'sha256':info['certificates'][0]['sha256'],'eligible':root_eligible(row)})
    return {'identities':identities,'roots':roots}

def describe(conn,row):
    identity=conn.execute('SELECT id,name,pem FROM server_identities WHERE id=?',(row['identity_id'],)).fetchone()
    roots=list(conn.execute('SELECT b.* FROM certificate_bundles b JOIN eap_profile_cas c ON c.ca_id=b.id WHERE c.profile_id=? ORDER BY b.id',(row['id'],)))
    return {'id':row['id'],'name':row['name'],'identity_id':row['identity_id'],
            'identity_name':identity['name'] if identity else '(ontbreekt)',
            'ca_ids':[r['id'] for r in roots],'ca_names':[r['name'] for r in roots],
            'method':'tls','tls_min':'1.2','client_certificate_required':True,
            'references_eligible':bool(identity and identity_eligible(identity) and roots and all(root_eligible(r) for r in roots)),
            'status':'draft'}

def save(conn,item,ident=None):
    name=certificates.label(item.name)
    if len(set(item.ca_ids))!=len(item.ca_ids) or any(i<=0 for i in item.ca_ids):
        raise HTTPException(422,'Selecteer unieke vertrouwde root-CA’s.')
    identity=conn.execute('SELECT * FROM server_identities WHERE id=?',(item.identity_id,)).fetchone()
    if not identity or not identity_eligible(identity):
        raise HTTPException(422,'Selecteer een geldig servercertificaat met expliciete serverAuth EKU.')
    try:
        key=serialization.load_der_private_key(si.vault(conn).decrypt(identity['encrypted_key']),password=None)
        leaf=certificates.parse(identity['pem'].encode('ascii'))[0]
        if si.spki(key.public_key())!=si.spki(leaf.public_key()):
            raise ValueError('Key mismatch')
    except (InvalidToken,ValueError,TypeError):
        raise HTTPException(422,'Serveridentiteit: privésleutel kan niet worden gecontroleerd.') from None
    fingerprints=set()
    for ca_id in item.ca_ids:
        root=conn.execute('SELECT * FROM certificate_bundles WHERE id=?',(ca_id,)).fetchone()
        if not root or not root_eligible(root):
            raise HTTPException(422,'Selecteer uitsluitend afzonderlijk geïmporteerde, geldige, zelfondertekende root-CA’s.')
        fp=certificates.describe(root)['certificates'][0]['sha256']
        if fp in fingerprints:
            raise HTTPException(422,'Hetzelfde CA-certificaat is meermaals geselecteerd.')
        fingerprints.add(fp)
    if ident is None:
        ident=conn.execute('INSERT INTO eap_profiles(name,identity_id) VALUES(?,?)',(name,item.identity_id)).lastrowid
    else:
        if not conn.execute('UPDATE eap_profiles SET name=?,identity_id=? WHERE id=?',(name,item.identity_id,ident)).rowcount:
            raise HTTPException(404,'EAP-profiel niet gevonden.')
        conn.execute('DELETE FROM eap_profile_cas WHERE profile_id=?',(ident,))
    conn.executemany('INSERT INTO eap_profile_cas(profile_id,ca_id) VALUES(?,?)',[(ident,i) for i in item.ca_ids])
    return describe(conn,conn.execute('SELECT * FROM eap_profiles WHERE id=?',(ident,)).fetchone())


def validation_material(conn,ident):
    row=conn.execute('SELECT * FROM eap_profiles WHERE id=?',(ident,)).fetchone()
    if not row:
        raise HTTPException(404,'EAP-profiel niet gevonden.')
    info=describe(conn,row)
    if not info['references_eligible']:
        raise HTTPException(422,'Certificaatselectie niet meer geldig.')
    identity=conn.execute('SELECT * FROM server_identities WHERE id=?',(row['identity_id'],)).fetchone()
    try:
        key=serialization.load_der_private_key(si.vault(conn).decrypt(identity['encrypted_key']),password=None)
        leaf=certificates.parse(identity['pem'].encode('ascii'))[0]
        if si.spki(key.public_key())!=si.spki(leaf.public_key()):
            raise ValueError('Key mismatch')
        pem=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()).decode('ascii')
    except (InvalidToken,ValueError,TypeError):
        raise HTTPException(422,'Serveridentiteit: privésleutel kan niet worden gecontroleerd.') from None
    roots=[r['pem'] for r in conn.execute('SELECT b.pem FROM certificate_bundles b JOIN eap_profile_cas c ON c.ca_id=b.id WHERE c.profile_id=? ORDER BY b.id',(ident,))]
    return {'action':'eap_tls_check','server_chain':identity['pem'],'private_key':pem,'roots':roots}
