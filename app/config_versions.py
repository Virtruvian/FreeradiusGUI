"""Immutable candidate snapshots. No activation or runtime access."""
import difflib
import json
from datetime import datetime, timezone
from fastapi import HTTPException
from cryptography.fernet import InvalidToken
from cryptography.hazmat.primitives import hashes
import certificates
import eap_profiles
import server_identities as si

def init_versions(conn):
    conn.execute('''CREATE TABLE IF NOT EXISTS config_versions (
        id INTEGER PRIMARY KEY,
        created_at TEXT NOT NULL,
        payload TEXT NOT NULL,
        diff TEXT NOT NULL
    )''')
    conn.execute('''CREATE TABLE IF NOT EXISTS config_validation (
        version_id INTEGER PRIMARY KEY, status TEXT NOT NULL, engine TEXT NOT NULL, checked_at TEXT NOT NULL
    )''')

def capture(conn, render_clients, render_users):
    clients = [dict(r) for r in conn.execute('SELECT name,address,secret FROM clients ORDER BY name')]
    users = [dict(r) for r in conn.execute('SELECT username,password_hash,enabled FROM local_users WHERE enabled=1 ORDER BY username')]
    return {
        'schema':1,
        'clients':clients,
        'users':users,
        'files':{
            'clients.conf':render_clients(clients,masked=False),
            'authorize':render_users(users,masked=False),
        },
        'preview':{
            'clients.conf':render_clients(clients,masked=True),
            'authorize':render_users(users,masked=True),
        },
    }

def redacted_diff(old, new):
    lines=[]
    for name in ('clients.conf','authorize','eap'):
        before=old['preview'].get(name,'') if old else ''
        after=new['preview'].get(name,'')
        lines.extend(difflib.unified_diff(before.splitlines(),after.splitlines(),
                    fromfile='previous/'+name,tofile='candidate/'+name,lineterm=''))
    if old:
        # A masked text diff alone cannot reveal credential-only rotations.
        for group,key,field,label in (
            ('clients','name','secret','Shared secret gewijzigd'),
            ('users','username','password_hash','Wachtwoordhash gewijzigd'),
        ):
            previous={r[key]:r[field] for r in old[group]}
            for row in new[group]:
                name=row[key]
                if name in previous and previous[name]!=row[field]:
                    lines.append(label+': '+name)
    return '\n'.join(lines) or 'Geen zichtbare wijzigingen.'

def combined_request(snapshot):
    request={'action':'combined_eap_check','files':snapshot['files'],
             'material':snapshot['eap']['material'],'rules':snapshot['eap']['rules']}
    if len(json.dumps(request,ensure_ascii=True).encode()+b'\n')>1024*1024-256:
        raise HTTPException(422,'EAP-kandidaat is te groot voor de validator.')
    return request

def capture_eap(conn, snapshot, profile_id):
    profile=conn.execute('SELECT * FROM eap_profiles WHERE id=?',(profile_id,)).fetchone()
    if not profile:
        raise HTTPException(404,'EAP-profiel niet gevonden.')
    material=eap_profiles.validation_material(conn,profile_id)
    info=eap_profiles.describe(conn,profile)
    rules=[]
    for row in conn.execute('SELECT priority,identity,action,enabled,vlan_id FROM network_policies WHERE profile_id=? ORDER BY priority',(profile_id,)):
        r=dict(row)
        r['enabled']=bool(r['enabled'])
        rules.append(r)
    if len(rules)>256:
        raise HTTPException(422,'Maximaal 256 netwerkregels per EAP-kandidaat.')
    if len(json.dumps({'material':material,'rules':rules},ensure_ascii=True).encode())>1024*1024-8192:
        raise HTTPException(422,'EAP-kandidaat is te groot.')
    def fingerprints(pem):
        return [c.fingerprint(hashes.SHA256()).hex().upper() for c in certificates.parse(pem.encode('ascii'))]
    public={'profile_id':profile_id,'profile_name':profile['name'],
            'server_identity':info['identity_name'],
            'server_chain_sha256':fingerprints(material['server_chain']),
            'trusted_roots':sorted(fingerprints(pem)[0] for pem in material['roots']),
            'method':'EAP-TLS','tls_min':'1.2','tls_max':'1.2',
            'default_action':'deny','rules':rules}
    snapshot['schema']=2
    snapshot['eap']={'material':material,'rules':rules}
    combined_request(snapshot)
    snapshot['preview']['eap']=json.dumps(public,ensure_ascii=True,sort_keys=True,indent=2)
    return snapshot

def seal(conn,snapshot):
    if snapshot['schema']==1:
        return snapshot
    # Keep the complete candidate (including PAP secrets and EAP private key)
    # inside the encrypted envelope. Older UI versions cannot find a 'files' key.
    encrypted=si.vault(conn).encrypt(json.dumps(snapshot,ensure_ascii=True,sort_keys=True).encode())
    return {'schema':2,'clients_count':len(snapshot['clients']),'users_count':len(snapshot['users']),
            'preview':snapshot['preview'],'encrypted':encrypted.decode('ascii')}

def unseal(conn,payload):
    if payload.get('schema')==1:
        return payload
    if payload.get('schema')!=2:
        raise HTTPException(409,'Onbekende configuratieversie.')
    try:
        snapshot=json.loads(si.vault(conn).decrypt(payload['encrypted'].encode('ascii')))
        if (snapshot['schema']!=2 or snapshot['preview']!=payload['preview'] or
                len(snapshot['clients'])!=payload['clients_count'] or len(snapshot['users'])!=payload['users_count']):
            raise ValueError('Snapshot mismatch')
        return snapshot
    except (InvalidToken,ValueError,TypeError,KeyError,AttributeError):
        raise HTTPException(503,'Versleutelde kandidaat kan niet worden geopend.') from None

def summary(row):
    p=json.loads(row['payload'])
    return {'id':row['id'],'created_at':row['created_at'],
            'status':row['validation_status'] or 'unvalidated', 'engine':row['engine'], 'checked_at':row['checked_at'],
            'mode':'eap_tls' if p['schema']==2 else 'pap',
            'clients':p['clients_count'] if p['schema']==2 else len(p['clients']),
            'users':p['users_count'] if p['schema']==2 else len(p['users'])}

VERSION_SELECT = ('SELECT v.*, q.status AS validation_status, q.engine, q.checked_at '
                  'FROM config_versions v LEFT JOIN config_validation q ON q.version_id=v.id ')

def get_version(conn, ident):
    return conn.execute(VERSION_SELECT+'WHERE v.id=?',(ident,)).fetchone()

def list_versions(conn, limit=50):
    return [summary(r) for r in conn.execute(VERSION_SELECT+'ORDER BY v.id DESC LIMIT ?', (limit,))]

def record_validation(conn, ident, status, engine):
    conn.execute('INSERT INTO config_validation VALUES(?,?,?,?) ON CONFLICT(version_id) DO UPDATE SET status=excluded.status, engine=excluded.engine, checked_at=excluded.checked_at',
                 (ident,status,engine,datetime.now(timezone.utc).isoformat(timespec='seconds')))
    return version_detail(get_version(conn,ident))

def version_detail(row):
    p=json.loads(row['payload'])
    return {**summary(row),'preview':p['preview'],'diff':row['diff']}

def create_version(conn, render_clients, render_users, profile_id=None):
    # Caller holds an immediate SQLite transaction so the read and insert
    # refer to the same draft, even when two admins submit simultaneously.
    new=capture(conn,render_clients,render_users)
    if profile_id is not None:
        new=capture_eap(conn,new,profile_id)
    previous=conn.execute(VERSION_SELECT+'ORDER BY v.id DESC LIMIT 1').fetchone()
    old=unseal(conn,json.loads(previous['payload'])) if previous else None
    if old == new:
        return version_detail(previous),False
    cur=conn.execute('INSERT INTO config_versions(created_at,payload,diff) VALUES(?,?,?)',
        (datetime.now(timezone.utc).isoformat(timespec='seconds'),json.dumps(seal(conn,new),ensure_ascii=True,sort_keys=True),redacted_diff(old,new)))
    row=get_version(conn,cur.lastrowid)
    return version_detail(row),True
