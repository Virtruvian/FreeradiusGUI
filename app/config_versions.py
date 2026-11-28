"""Immutable candidate snapshots. No activation or runtime access."""
import difflib
import json
from datetime import datetime, timezone

def init_versions(conn):
    conn.execute('''CREATE TABLE IF NOT EXISTS config_versions (
        id INTEGER PRIMARY KEY,
        created_at TEXT NOT NULL,
        payload TEXT NOT NULL,
        diff TEXT NOT NULL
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
    for name in ('clients.conf','authorize'):
        before=old['preview'][name] if old else ''
        after=new['preview'][name]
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

def summary(row):
    p=json.loads(row['payload'])
    return {'id':row['id'],'created_at':row['created_at'],
            'status':'unvalidated','clients':len(p['clients']),'users':len(p['users'])}

def list_versions(conn, limit=50):
    return [summary(r) for r in conn.execute('SELECT * FROM config_versions ORDER BY id DESC LIMIT ?', (limit,))]

def version_detail(row):
    p=json.loads(row['payload'])
    return {**summary(row),'preview':p['preview'],'diff':row['diff']}

def create_version(conn, render_clients, render_users):
    # Caller holds an immediate SQLite transaction so the read and insert
    # refer to the same draft, even when two admins submit simultaneously.
    new=capture(conn,render_clients,render_users)
    previous=conn.execute('SELECT * FROM config_versions ORDER BY id DESC LIMIT 1').fetchone()
    old=json.loads(previous['payload']) if previous else None
    if old == new:
        return version_detail(previous),False
    cur=conn.execute('INSERT INTO config_versions(created_at,payload,diff) VALUES(?,?,?)',
        (datetime.now(timezone.utc).isoformat(timespec='seconds'),json.dumps(new,ensure_ascii=True,sort_keys=True),redacted_diff(old,new)))
    row=conn.execute('SELECT * FROM config_versions WHERE id=?',(cur.lastrowid,)).fetchone()
    return version_detail(row),True
