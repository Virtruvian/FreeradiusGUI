import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
import main
from fastapi.testclient import TestClient
import pytest

@pytest.fixture
def api(tmp_path,monkeypatch):
    monkeypatch.setattr(main,'DB',str(tmp_path/'test.db'))
    monkeypatch.setenv('UI_ADMIN_PASSWORD','test-password-very-long')
    with TestClient(main.app) as c:
        c.auth=('admin','test-password-very-long')
        c.headers['X-CSRF-Token']=main.TOKEN
        yield c

def test_clients(api):
    r=api.post('/api/clients',json={'name':'AP-01','address':'192.0.2.1'})
    assert r.status_code==201
    secret=r.json()['secret']; ident=r.json()['id']
    assert len(secret)==64
    s=api.get('/api/state').json()
    assert 'REDACTED' in s['preview'] and secret not in str(s)
    assert api.put(f'/api/clients/{ident}',json={'name':'AP-02','address':'192.0.2.2'}).status_code==200
    with main.db() as c:
        raw=main.render_clients(c.execute('SELECT * FROM clients'),masked=False)
        assert secret in raw and 'AP-02' in raw
    assert api.delete(f'/api/clients/{ident}').status_code==200
    assert api.get('/api/state').json()['clients']==[]

def test_invalid_client(api):
    for payload in [{'name':'bad }','address':'192.0.2.1'},{'name':'AP','address':'0.0.0.0/0'},{'name':'AP','address':'192.0.2.1','secret':'bad"\nconfiguration'}]:
        assert api.post('/api/clients',json=payload).status_code==422

def test_vlan(api):
    assert api.post('/api/vlans',json={'id':100,'name':'Staff'}).status_code==201
    assert api.post('/api/vlans',json={'id':100,'name':'Duplicate'}).status_code==409
    assert api.post('/api/vlans',json={'id':4095,'name':'Invalid'}).status_code==422
    assert api.put('/api/vlans/100',json={'id':101,'name':'Staff updated'}).status_code==200
    assert api.get('/api/state').json()['vlans'][0]['id']==101
    assert api.delete('/api/vlans/101').status_code==200

def test_security(api):
    assert api.get('/api/state',auth=('admin','wrong')).status_code==401
    assert api.post('/api/vlans',headers={'X-CSRF-Token':'wrong'},json={'id':1,'name':'test'}).status_code==403
    r=api.get('/')
    assert r.status_code==200 and 'FreeradiusUI' in r.text and r.headers['Cache-Control']=='no-store'

def test_local_users(api):
    payload={'username':'testuser','password':'TemporaryLabPassword2026','enabled':True}
    r=api.post('/api/users',json=payload)
    assert r.status_code==201
    ident=r.json()['id']
    s=api.get('/api/state').json()
    assert s['users']==[{'id':ident,'username':'testuser','enabled':1}]
    assert 'REDACTED' in s['users_preview'] and payload['password'] not in str(s)
    with main.db() as c:
        h=c.execute('SELECT password_hash FROM local_users').fetchone()[0]
        raw=main.render_users(c.execute('SELECT * FROM local_users'),masked=False)
    assert h.startswith('$6$') and h in raw and h not in str(s) and payload['password'] not in raw
    assert api.post('/api/users',json=payload).status_code==409
    assert api.put(f'/api/users/{ident}',json={'username':'testuser','enabled':False}).status_code==200
    with main.db() as c:
        assert c.execute('SELECT password_hash FROM local_users').fetchone()[0]==h
        assert 'testuser' not in main.render_users(c.execute('SELECT * FROM local_users'),masked=False)
    assert api.delete(f'/api/users/{ident}').status_code==200

def test_local_user_validation(api):
    for payload in [{'username':'DEFAULT','password':'LongTestPassword'},{'username':'invalid name','password':'LongTestPassword'},{'username':'testuser','password':'short'},{'username':'testuser','password':'LongTest\nPassword'}]:
        assert api.post('/api/users',json=payload).status_code==422
    r=api.post('/api/users',json={'username':'testuser','password':{'value':'secret-marker'}})
    assert r.status_code==422 and 'secret-marker' not in r.text
    assert api.post('/api/users',headers={'X-CSRF-Token':'wrong'},json={'username':'testuser','password':'LongTestPassword'}).status_code==403

def test_radius_health(api,tmp_path,monkeypatch):
    import json,time,radius_status
    path=tmp_path/'status.json'
    monkeypatch.setattr(radius_status,'STATUS_FILE',path)
    now=int(time.time())
    assert api.get('/api/radius-status').json()=={'status':'not_connected','checked_at':None}
    for status in ('starting','healthy','unhealthy'):
        path.write_text(json.dumps({'status':status,'checked_at':now,'ignored':'not returned'}))
        expected={'status':status,'checked_at':now}
        assert api.get('/api/radius-status').json()==expected
        assert api.get('/api/state').json()['radius_health']==expected
    for stamp in (now-91,now+600):
        path.write_text(json.dumps({'status':'healthy','checked_at':stamp}))
        assert api.get('/api/radius-status').json()['status']=='stale'
    for invalid in ('not JSON','[]','{"status":"healthy","checked_at":true}','{"status":"x","checked_at":1}', 'x'*1025):
        path.write_text(invalid)
        assert api.get('/api/radius-status').json()['status']=='unknown'
    assert api.get('/api/radius-status',auth=('admin','wrong')).status_code==401

def test_config_versions(api):
    secret1='SyntheticClientSecret001'
    secret2='SyntheticClientSecret002'
    password='SyntheticUserPassword001'
    ident=api.post('/api/clients',json={'name':'AP-01','address':'192.0.2.1','secret':secret1}).json()['id']
    assert api.post('/api/users',json={'username':'labuser','password':password}).status_code==201
    assert api.post('/api/config/versions',headers={'X-CSRF-Token':'wrong'}).status_code==403
    assert api.get('/api/config/versions',auth=('admin','wrong')).status_code==401
    first=api.post('/api/config/versions').json()
    assert first['created'] and first['version']['status']=='unvalidated'
    v1=first['version']['id']
    assert first['version']['clients']==1 and first['version']['users']==1
    assert 'REDACTED' in str(first) and secret1 not in str(first) and password not in str(first)
    assert not api.post('/api/config/versions').json()['created']
    assert api.put(f'/api/clients/{ident}',json={'name':'AP-01','address':'192.0.2.1','secret':secret2}).status_code==200
    second=api.post('/api/config/versions').json()
    assert second['created'] and 'Shared secret gewijzigd: AP-01' in second['version']['diff']
    assert secret1 not in str(second) and secret2 not in str(second)
    assert api.get(f'/api/config/versions/{v1}').json()==first['version']
    assert len(api.get('/api/config/versions').json()['versions'])==2
    assert api.get('/api/config/versions/9999').status_code==404
    with main.db() as c:
        import json
        snapshot=json.loads(c.execute('SELECT payload FROM config_versions WHERE id=?',(v1,)).fetchone()[0])
        assert secret1 in snapshot['files']['clients.conf'] and secret2 not in snapshot['files']['clients.conf']
        h=snapshot['users'][0]['password_hash']
        assert h in snapshot['files']['authorize'] and h not in str(first)

def test_candidate_validation(api,monkeypatch):
    import validation_client
    v=api.post('/api/config/versions').json()['version']
    ident=v['id']
    def fake(files):
        assert set(files)=={'clients.conf','authorize'}
        return 'valid','3.2.7'
    monkeypatch.setattr(validation_client,'validate_files',fake)
    assert api.post(f'/api/config/versions/{ident}/validate',headers={'X-CSRF-Token':'wrong'}).status_code==403
    result=api.post(f'/api/config/versions/{ident}/validate').json()
    assert result['status']=='valid' and result['engine']=='3.2.7'
    assert result['preview']==v['preview'] and result['diff']==v['diff']
    assert api.get('/api/config/versions').json()['versions'][0]['status']=='valid'
    def unavailable(files):
        raise OSError('private worker detail')
    monkeypatch.setattr(validation_client,'validate_files',unavailable)
    r=api.post(f'/api/config/versions/{ident}/validate')
    assert r.status_code==503 and 'private worker detail' not in r.text
    assert api.get(f'/api/config/versions/{ident}').json()['status']=='valid'

def test_activation_requires_validated_and_expected_version(api,monkeypatch):
    import activation_client
    v=api.post('/api/config/versions').json()['version']
    ident=v['id']
    def runtime(payload,timeout=100):
        if payload['action']=='status':
            return {'status':'ready','active_version':0,'digest':'0'*64}
        assert payload['action']=='activate' and payload['expected_version']==0
        assert payload['version']==ident and set(payload['files'])=={'clients.conf','authorize'}
        return {'status':'applied','active_version':ident,'digest':activation_client.digest(payload['files'])}
    monkeypatch.setattr(activation_client,'request',runtime)
    assert api.post(f'/api/config/versions/{ident}/activate',json={'expected_version':0}).status_code==409
    with main.db() as c:
        main.config_versions.record_validation(c,ident,'valid','3.2.7')
    preview=api.get(f'/api/config/versions/{ident}/activation-preview').json()
    assert preview['can_activate'] and preview['active_version']==0
    assert api.post(f'/api/config/versions/{ident}/activate',json={'expected_version':1}).status_code==409
    assert api.post(f'/api/config/versions/{ident}/activate',json={'expected_version':0},headers={'X-CSRF-Token':'wrong'}).status_code==403
    assert api.post(f'/api/config/versions/{ident}/activate',json={'expected_version':0}).json()=={'status':'applied','active_version':ident}

def test_public_certificate_inventory(api):
    import base64
    from datetime import datetime,timedelta,timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key=ec.generate_private_key(ec.SECP256R1())
    name=x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,'Synthetic Lab CA')])
    now=datetime.now(timezone.utc)
    cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name)
          .public_key(key.public_key()).serial_number(1)
          .not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=90))
          .add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True)
          .sign(key,hashes.SHA256()))
    pem=cert.public_bytes(serialization.Encoding.PEM)
    def data(raw): return base64.b64encode(raw).decode()
    r=api.post('/api/certificates',json={'name':'Lab CA','data':data(pem)})
    assert r.status_code==201
    bundle=r.json()
    assert bundle['certificates'][0]['is_ca'] and bundle['certificates'][0]['status']=='current'
    assert bundle['chain_links']==[]
    assert 'BEGIN CERTIFICATE' not in r.text
    ident=bundle['id']
    assert api.put(f'/api/certificates/{ident}',json={'name':'Renamed CA'}).status_code==200
    assert api.post('/api/certificates',json={'name':'DER CA','data':data(cert.public_bytes(serialization.Encoding.DER))}).status_code==201
    private=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
    for bad in (private,pem+private,pem+pem,b'invalid'):
        assert api.post('/api/certificates',json={'name':'Invalid','data':data(bad)}).status_code==422
    assert api.get('/api/certificates',auth=('admin','wrong')).status_code==401
    assert api.delete(f'/api/certificates/{ident}',headers={'X-CSRF-Token':'wrong'}).status_code==403
    assert api.delete(f'/api/certificates/{ident}').status_code==200

def test_server_identity(api,tmp_path,monkeypatch):
    import base64
    import server_identities as si
    from datetime import datetime,timedelta,timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import pkcs12
    from cryptography.fernet import Fernet
    monkeypatch.setattr(si,'KEY_FILE',tmp_path/'identity.key')
    key=ec.generate_private_key(ec.SECP256R1())
    name=x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,'radius.example.test')])
    now=datetime.now(timezone.utc)
    cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(1).not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True).sign(key,hashes.SHA256()))
    def b64(raw): return base64.b64encode(raw).decode()
    pem=cert.public_bytes(serialization.Encoding.PEM)
    raw=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
    pfx=pkcs12.serialize_key_and_certificates(b'lab',key,cert,None,serialization.BestAvailableEncryption(b'SyntheticPass'))
    payload={'name':'Lab identity','format':'pkcs12','data':b64(pfx),'password':'SyntheticPass'}
    assert api.post('/api/server-identities',json={**payload,'password':'wrong'}).status_code==422
    r=api.post('/api/server-identities',json=payload)
    assert r.status_code==201
    ident=r.json()['id']
    assert 'encrypted_key' not in r.text and 'SyntheticPass' not in r.text
    with main.db() as c:
        encrypted=c.execute('SELECT encrypted_key FROM server_identities WHERE id=?',(ident,)).fetchone()[0]
        plaintext=Fernet(si.KEY_FILE.read_bytes()).decrypt(encrypted)
        assert plaintext==key.private_bytes(serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
        assert (si.KEY_FILE.stat().st_mode & 0o777)==0o600
    assert api.post('/api/server-identities',json={'name':'PEM','format':'pem','data':b64(pem),'key':b64(raw)}).status_code==201
    other=ec.generate_private_key(ec.SECP256R1()).private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
    assert api.post('/api/server-identities',json={'name':'Mismatch','format':'pem','data':b64(pem),'key':b64(other)}).status_code==422
    assert api.get('/api/server-identities',auth=('admin','wrong')).status_code==401
    assert api.delete(f'/api/server-identities/{ident}',headers={'X-CSRF-Token':'wrong'}).status_code==403
    assert api.put(f'/api/server-identities/{ident}',json={'name':'Renamed'}).status_code==200
    si.KEY_FILE.unlink()
    assert api.post('/api/server-identities',json={**payload,'name':'Missing vault'}).status_code==503
    assert not si.KEY_FILE.exists()
    assert api.delete(f'/api/server-identities/{ident}').status_code==200

def test_csr_lifecycle(api,tmp_path,monkeypatch):
    import base64
    import server_identities as si
    from datetime import datetime,timedelta,timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID
    monkeypatch.setattr(si,'KEY_FILE',tmp_path/'identity.key')
    body={'name':'CSR lab','common_name':'radius.example.test','dns_names':['radius2.example.test'],'algorithm':'ec256'}
    assert api.post('/api/csr-requests',json={**body,'common_name':'*.example.test'}).status_code==422
    assert api.post('/api/csr-requests',json=body,headers={'X-CSRF-Token':'wrong'}).status_code==403
    r=api.post('/api/csr-requests',json=body)
    assert r.status_code==201
    ident=r.json()['id']
    path=f'/api/csr-requests/{ident}'
    assert 'encrypted_key' not in r.text
    download=api.get(path+'/download')
    assert download.status_code==200 and b'PRIVATE KEY' not in download.content
    csr=x509.load_pem_x509_csr(download.content)
    assert csr.is_signature_valid
    assert api.get(path+'/download',auth=('admin','wrong')).status_code==401
    ca=ec.generate_private_key(ec.SECP256R1())
    now=datetime.now(timezone.utc)
    def sign(pub,names):
        cert=(x509.CertificateBuilder().subject_name(csr.subject).issuer_name(csr.subject)
              .public_key(pub).serial_number(42).not_valid_before(now-timedelta(days=1))
              .not_valid_after(now+timedelta(days=30)).add_extension(x509.BasicConstraints(ca=False,path_length=None),True)
              .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]),False)
              .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),False).sign(ca,hashes.SHA256()))
        return {'data':base64.b64encode(cert.public_bytes(serialization.Encoding.PEM)).decode()}
    names=r.json()['dns_names']
    assert api.post(path+'/complete',json=sign(ca.public_key(),names)).status_code==422
    assert api.post(path+'/complete',json=sign(csr.public_key(),names[:1])).status_code==422
    assert len(api.get('/api/csr-requests').json()['requests'])==1
    assert api.post(path+'/complete',json=sign(csr.public_key(),names)).status_code==200
    assert api.get('/api/csr-requests').json()['requests']==[]
    assert api.get('/api/server-identities').json()['identities'][0]['name']=='CSR lab'
    assert api.get(path+'/download').status_code==404

def test_eap_drafts(api,tmp_path,monkeypatch):
    import base64
    import server_identities as si
    from datetime import datetime,timedelta,timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
    monkeypatch.setattr(si,'KEY_FILE',tmp_path/'identity.key')
    now=datetime.now(timezone.utc)
    ca=ec.generate_private_key(ec.SECP256R1())
    key=ec.generate_private_key(ec.SECP256R1())
    root_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'Lab Root')])
    leaf_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'radius.example.test')])
    def make(pub,subject,issuer,signer,is_ca,serial):
        b=(x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
            .public_key(pub).serial_number(serial).not_valid_before(now-timedelta(days=1))
            .not_valid_after(now+timedelta(days=90)).add_extension(x509.BasicConstraints(ca=is_ca,path_length=None),True))
        if not is_ca:b=b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),False)
        return b.sign(signer,hashes.SHA256()).public_bytes(serialization.Encoding.PEM)
    root=make(ca.public_key(),root_name,root_name,ca,True,1)
    leaf=make(key.public_key(),leaf_name,root_name,ca,False,2)
    def b64(raw):return base64.b64encode(raw).decode()
    ca_id=api.post('/api/certificates',json={'name':'Lab Root','data':b64(root)}).json()['id']
    bad_id=api.post('/api/certificates',json={'name':'Not CA','data':b64(leaf)}).json()['id']
    identity=api.post('/api/server-identities',json={'name':'Server','format':'pem','data':b64(leaf+root),'key':b64(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))}).json()['id']
    body={'name':'WiFi TLS','identity_id':identity,'ca_ids':[ca_id]}
    before=api.post('/api/config/versions').json()['version']['id']
    assert api.post('/api/eap-profiles',json={**body,'ca_ids':[bad_id]}).status_code==422
    assert api.post('/api/eap-profiles',json=body,headers={'X-CSRF-Token':'wrong'}).status_code==403
    r=api.post('/api/eap-profiles',json=body)
    assert r.status_code==201
    profile=r.json()
    assert profile['status']=='draft' and profile['references_eligible']
    import validation_client
    def fake_eap_check(material):
        assert set(material)=={'action','server_chain','private_key','roots'}
        assert material['action']=='eap_tls_check' and 'BEGIN PRIVATE KEY' in material['private_key']
        assert len(material['roots'])==1
        return 'valid','3.2.7'
    monkeypatch.setattr(validation_client,'validate_files',fake_eap_check)
    check_path=f"/api/eap-profiles/{profile['id']}/validate"
    assert api.post(check_path,headers={'X-CSRF-Token':'wrong'}).status_code==403
    result=api.post(check_path).json()
    assert result=={'status':'valid','engine':'3.2.7','scope':'isolated_eap_tls_syntax'}
    assert 'encrypted_key' not in r.text
    ident=profile['id']
    assert api.get('/api/eap-profiles',auth=('admin','wrong')).status_code==401
    assert api.delete(f'/api/certificates/{ca_id}').status_code==409
    assert api.delete(f'/api/server-identities/{identity}').status_code==409
    assert api.put(f'/api/eap-profiles/{ident}',json={**body,'name':'Wired TLS'}).status_code==200
    assert api.post('/api/config/versions').json()['version']['id']==before
    assert api.post('/api/vlans',json={'id':100,'name':'Lab'}).status_code==201
    rule={'name':'Allow','profile_id':ident,'priority':100,'identity':'lab-client','action':'allow','vlan_id':100}
    assert api.post('/api/network-policies',json=rule,headers={'X-CSRF-Token':'wrong'}).status_code==403
    assert api.get('/api/network-policies',auth=('admin','wrong')).status_code==401
    a=api.post('/api/network-policies',json=rule)
    assert a.status_code==201
    assert api.post('/api/network-policies',json=rule).status_code==409
    assert api.post('/api/network-policies',json={**rule,'priority':50,'action':'deny'}).status_code==422
    d=api.post('/api/network-policies',json={**rule,'priority':50,'action':'deny','vlan_id':None,'name':'Deny'})
    assert d.status_code==201
    sim={'profile_id':ident,'username':'lab-client','certificate_cn':'lab-client'}
    assert api.post('/api/network-policies/simulate',json=sim).json()['decision']=='deny'
    assert api.delete('/api/network-policies/'+str(d.json()['id'])).status_code==200
    decision=api.post('/api/network-policies/simulate',json=sim).json()
    assert decision['decision']=='allow' and decision['vlan_id']==100
    import json
    from main import config_versions
    secret='SyntheticSnapshotSecret001'
    assert api.post('/api/clients',json={'name':'LabAP','address':'192.0.2.1','secret':secret}).status_code==201
    request={'profile_id':ident}
    assert api.post('/api/config/versions',json=request,headers={'X-CSRF-Token':'wrong'}).status_code==403
    snap=api.post('/api/config/versions',json=request).json()
    assert snap['created'] and snap['version']['mode']=='eap_tls'
    sid=snap['version']['id']
    assert secret not in str(snap) and 'PRIVATE KEY' not in str(snap) and 'encrypted' not in str(snap)
    assert '"vlan_id": 100' in snap['version']['preview']['eap']
    assert not api.post('/api/config/versions',json=request).json()['created']
    with main.db() as c:
        envelope=json.loads(c.execute('SELECT payload FROM config_versions WHERE id=?',(sid,)).fetchone()[0])
        assert set(envelope)=={'schema','clients_count','users_count','preview','encrypted'}
        assert secret not in json.dumps(envelope) and 'BEGIN PRIVATE KEY' not in json.dumps(envelope)
        saved=config_versions.unseal(c,envelope)
        assert secret in saved['files']['clients.conf'] and 'BEGIN PRIVATE KEY' in saved['eap']['material']['private_key']
        assert saved['eap']['rules'][0]['vlan_id']==100
    def combined(files):
        assert files==config_versions.combined_request(saved)
        return 'valid','3.2.7'
    monkeypatch.setattr(validation_client,'validate_files',combined)
    assert api.post(f'/api/config/versions/{sid}/validate',headers={'X-CSRF-Token':'wrong'}).status_code==403
    result=api.post(f'/api/config/versions/{sid}/validate')
    assert result.status_code==200 and result.json()['status']=='valid'
    snap['version']=result.json()
    assert secret not in result.text and 'BEGIN PRIVATE KEY' not in result.text
    import activation_client
    active={'status':'ready','active_version':0,'digest':'0'*64,'supports_eap':False}
    def fake_runtime(payload,timeout=100):
        if payload['action']=='status':
            return dict(active)
        assert payload['action']=='activate' and payload['expected_version']==active['active_version']
        if payload['version']==sid:
            assert payload['files']==config_versions.combined_request(saved)
        else:
            assert set(payload['files'])=={'clients.conf','authorize'}
        active.update(active_version=payload['version'],digest=activation_client.digest(payload['files']))
        return {**active,'status':'applied'}
    monkeypatch.setattr(activation_client,'request',fake_runtime)
    assert api.get(f'/api/config/versions/{sid}/activation-preview').status_code==409
    active['supports_eap']=True
    assert api.get(f'/api/config/versions/{sid}/activation-preview').json()['can_activate']
    assert api.post(f'/api/config/versions/{sid}/activate',json={'expected_version':1}).status_code==409
    assert api.post(f'/api/config/versions/{sid}/activate',json={'expected_version':0}).json()['status']=='applied'
    assert api.get('/api/config/active').json()['active_version']==sid
    with main.db() as c:
        config_versions.record_validation(c,before,'valid','3.2.7')
    assert api.get(f'/api/config/versions/{before}/activation-preview').json()['can_activate']
    assert api.post(f'/api/config/versions/{before}/activate',json={'expected_version':sid}).json()['status']=='applied'
    assert api.post('/api/network-policies/simulate',json={**sim,'certificate_cn':'other'}).json()['decision']=='deny'
    assert api.delete('/api/vlans/100').status_code==409
    assert api.delete(f'/api/eap-profiles/{ident}').status_code==409
    assert api.put('/api/network-policies/'+str(a.json()['id']),json={**rule,'enabled':False}).status_code==200
    assert api.post('/api/network-policies/simulate',json=sim).json()['decision']=='deny'
    changed=api.post('/api/config/versions',json=request).json()
    assert changed['created'] and changed['version']['id']!=sid
    assert '"enabled": false' in changed['version']['preview']['eap']
    assert api.get(f'/api/config/versions/{sid}').json()==snap['version']
    assert api.delete('/api/network-policies/'+str(a.json()['id'])).status_code==200
    assert api.delete('/api/vlans/100').status_code==200
    assert api.delete(f'/api/eap-profiles/{ident}').status_code==200
    assert api.delete(f'/api/certificates/{ca_id}').status_code==200
    assert api.delete(f'/api/server-identities/{identity}').status_code==200
    assert api.get(f'/api/config/versions/{sid}').json()==snap['version']
    with main.db() as c:
        assert config_versions.unseal(c,envelope)==saved
    # Retained candidates still need the old vault after source removal.
    si.KEY_FILE.unlink()
    with main.db() as c:
        from fastapi import HTTPException
        with pytest.raises(HTTPException) as exc:
            si.vault(c,create=True)
        assert exc.value.status_code==503
        assert not si.KEY_FILE.exists()


def test_ad_draft(api):
    path='/api/ad-settings'
    assert api.get(path).json()=={'configured':False,'status':'not_configured','draft':None}
    initial=api.post('/api/config/versions').json()['version']['id']
    draft={'domain':' AD.Example.TEST. ','netbios':'example','computer':'radius-lab',
           'dns_servers':['192.0.2.10','2001:db8::10'],'preferred_dc':'DC01.ad.example.test'}
    assert api.get(path,auth=('admin','wrong')).status_code==401
    assert api.put(path,json=draft,headers={'X-CSRF-Token':'wrong'}).status_code==403
    result=api.put(path,json=draft)
    assert result.status_code==200
    assert result.json()=={'configured':True,'status':'draft','draft':{
        'domain':'ad.example.test','realm':'AD.EXAMPLE.TEST','netbios':'EXAMPLE',
        'computer':'RADIUS-LAB','dns_servers':['192.0.2.10','2001:db8::10'],
        'preferred_dc':'dc01.ad.example.test'}}
    assert api.get(path).json()==result.json()
    assert api.get('/api/state').json()['ad_status']=='draft'
    for invalid in (
        {'domain':'ad.test\n[global]'}, {'domain':'localhost'}, {'domain':'192.0.2.10'},
        {'netbios':'EXAMPLE;bad'}, {'computer':'EXAMPLE'}, {'computer':'12345'},
        {'dns_servers':['127.0.0.1']}, {'dns_servers':['::ffff:127.0.0.1']},
        {'dns_servers':['192.0.2.10','192.0.2.10']}, {'preferred_dc':'dc.other.test'},
        {'join_password':'must-not-be-saved'},
    ):
        assert api.put(path,json={**draft,**invalid}).status_code==422
        assert api.get(path).json()==result.json()
    assert api.post('/api/config/versions').json()['version']['id']==initial
    assert api.delete(path,headers={'X-CSRF-Token':'wrong'}).status_code==403
    assert api.delete(path).json()['status']=='not_configured'
    assert api.get('/api/state').json()['ad_status']=='not_configured'
