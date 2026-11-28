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
            'status':row['validation_status'] or 'unvalidated', 'engine':row['engine'], 'checked_at':row['checked_at'], 'clients':len(p['clients']),'users':len(p['users'])}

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

def create_version(conn, render_clients, render_users):
    # Caller holds an immediate SQLite transaction so the read and insert
    # refer to the same draft, even when two admins submit simultaneously.
    new=capture(conn,render_clients,render_users)
    previous=conn.execute(VERSION_SELECT+'ORDER BY v.id DESC LIMIT 1').fetchone()
    old=json.loads(previous['payload']) if previous else None
    if old == new:
        return version_detail(previous),False
    cur=conn.execute('INSERT INTO config_versions(created_at,payload,diff) VALUES(?,?,?)',
        (datetime.now(timezone.utc).isoformat(timespec='seconds'),json.dumps(new,ensure_ascii=True,sort_keys=True),redacted_diff(old,new)))
    row=get_version(conn,cur.lastrowid)
    return version_detail(row),True
