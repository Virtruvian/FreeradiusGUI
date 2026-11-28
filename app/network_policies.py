"""Ordered EAP-TLS policy drafts; never grant real access from a simulation."""
from typing import Literal
from pydantic import BaseModel, Field
from fastapi import HTTPException
from local_users import USERNAME
from certificates import label

class Rule(BaseModel):
    name: str = Field(max_length=80)
    profile_id: int = Field(gt=0)
    priority: int = Field(ge=1,le=10000)
    identity: str = Field(max_length=64)
    action: Literal['allow','deny']
    enabled: bool = True
    vlan_id: int | None = Field(default=None,ge=1,le=4094)

class Simulation(BaseModel):
    profile_id: int = Field(gt=0)
    username: str = Field(max_length=64)
    certificate_cn: str = Field(max_length=64)

def init_policies(c):
    c.execute('''CREATE TABLE IF NOT EXISTS network_policies (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        profile_id INTEGER NOT NULL REFERENCES eap_profiles(id) ON DELETE RESTRICT,
        priority INTEGER NOT NULL CHECK(priority BETWEEN 1 AND 10000),
        identity TEXT NOT NULL,
        action TEXT NOT NULL CHECK(action IN ('allow','deny')),
        enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
        vlan_id INTEGER REFERENCES vlans(id) ON DELETE RESTRICT,
        UNIQUE(profile_id,priority),
        CHECK(action='allow' OR vlan_id IS NULL)
    )''')

def list_rules(c):
    return [dict(r) for r in c.execute('SELECT p.*,e.name AS profile_name,v.name AS vlan_name FROM network_policies p JOIN eap_profiles e ON e.id=p.profile_id LEFT JOIN vlans v ON v.id=p.vlan_id ORDER BY p.profile_id,p.priority')]

def save(c,item,ident=None):
    if not USERNAME.fullmatch(item.identity) or item.identity.upper()=='DEFAULT':
        raise HTTPException(422,'Gebruik een exacte ASCII-identiteit (maximaal 64 tekens, geen wildcard).')
    if not c.execute('SELECT 1 FROM eap_profiles WHERE id=?',(item.profile_id,)).fetchone():
        raise HTTPException(422,'EAP-profiel niet gevonden.')
    if item.vlan_id is not None:
        if item.action!='allow':
            raise HTTPException(422,'Een weigerregel kan geen VLAN toewijzen.')
        if not c.execute('SELECT 1 FROM vlans WHERE id=?',(item.vlan_id,)).fetchone():
            raise HTTPException(422,'VLAN niet gevonden.')
    values=(label(item.name),item.profile_id,item.priority,item.identity,item.action,int(item.enabled),item.vlan_id)
    if ident is None:
        ident=c.execute('INSERT INTO network_policies(name,profile_id,priority,identity,action,enabled,vlan_id) VALUES(?,?,?,?,?,?,?)',values).lastrowid
    elif not c.execute('UPDATE network_policies SET name=?,profile_id=?,priority=?,identity=?,action=?,enabled=?,vlan_id=? WHERE id=?',(*values,ident)).rowcount:
        raise HTTPException(404,'Netwerkregel niet gevonden.')
    return next(r for r in list_rules(c) if r['id']==ident)

def simulate(c,item):
    if not c.execute('SELECT 1 FROM eap_profiles WHERE id=?',(item.profile_id,)).fetchone():
        raise HTTPException(404,'EAP-profiel niet gevonden.')
    # This tests rule ordering and exact identity binding only; no certificate
    # or RADIUS authentication takes place in this function.
    for r in c.execute('SELECT * FROM network_policies WHERE profile_id=? AND enabled=1 ORDER BY priority',(item.profile_id,)):
        if r['identity']==item.username==item.certificate_cn:
            return {'decision':r['action'],'rule_id':r['id'],'rule_name':r['name'],'vlan_id':r['vlan_id'],'scope':'simulation_only'}
    return {'decision':'deny','rule_id':None,'rule_name':None,'vlan_id':None,'scope':'simulation_only'}
