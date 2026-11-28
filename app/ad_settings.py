"""Optional AD domain draft; no credentials, DNS queries or domain join."""
import ipaddress
import json
import re
from pydantic import BaseModel, ConfigDict, Field
from fastapi import HTTPException

LABEL=re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?')
SHORT=re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,13}[A-Za-z0-9])?')

class DomainDraft(BaseModel):
    model_config=ConfigDict(extra='forbid')
    domain: str=Field(min_length=1,max_length=253)
    netbios: str=Field(min_length=1,max_length=15)
    computer: str=Field(min_length=1,max_length=15)
    dns_servers: list[str]=Field(default_factory=list,max_length=3)
    preferred_dc: str=Field(default='',max_length=253)

def fqdn(value):
    name=value.strip().lower().removesuffix('.')
    parts=name.split('.')
    if len(parts)<2 or len(name)>253 or not all(LABEL.fullmatch(p) for p in parts) or parts[-1].isdigit():
        raise HTTPException(422,'Gebruik een geldige DNS-domeinnaam of FQDN.')
    return name

def shortname(value):
    name=value.strip().upper()
    if not SHORT.fullmatch(name) or name.isdigit():
        raise HTTPException(422,'NetBIOS- en computernaam: 1–15 letters, cijfers of koppeltekens; niet uitsluitend cijfers.')
    return name

def values(item):
    domain=fqdn(item.domain)
    netbios=shortname(item.netbios)
    computer=shortname(item.computer)
    if netbios==computer:
        raise HTTPException(422,'Computernaam moet verschillen van de NetBIOS-domeinnaam.')
    dc=fqdn(item.preferred_dc) if item.preferred_dc.strip() else ''
    if dc and not dc.endswith('.'+domain):
        raise HTTPException(422,'Voorkeurs-DC moet binnen het opgegeven DNS-domein vallen.')
    dns=[]
    for raw in item.dns_servers:
        try:
            ip=ipaddress.ip_address(raw.strip())
            if ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local or getattr(ip,'scope_id',None) or getattr(ip,'ipv4_mapped',None):
                raise ValueError('Unsupported address')
        except ValueError:
            raise HTTPException(422,'DNS-server: geef een geldig unicast IPv4- of IPv6-adres op, geen loopback of link-local.') from None
        if str(ip) in dns:
            raise HTTPException(422,'DNS-server meermaals opgegeven.')
        dns.append(str(ip))
    return {'domain':domain,'realm':domain.upper(),'netbios':netbios,
            'computer':computer,'dns_servers':dns,'preferred_dc':dc}

def init_settings(conn):
    conn.execute('''CREATE TABLE IF NOT EXISTS ad_settings (
        id INTEGER PRIMARY KEY CHECK(id=1),
        domain TEXT NOT NULL, netbios TEXT NOT NULL, computer TEXT NOT NULL,
        dns_servers TEXT NOT NULL, preferred_dc TEXT NOT NULL
    )''')

def read(conn):
    row=conn.execute('SELECT domain,netbios,computer,dns_servers,preferred_dc FROM ad_settings WHERE id=1').fetchone()
    if row is None:
        return {'configured':False,'status':'not_configured','draft':None}
    draft=dict(row)
    draft['dns_servers']=json.loads(draft['dns_servers'])
    draft['realm']=draft['domain'].upper()
    return {'configured':True,'status':'draft','draft':draft}

def save(conn,item):
    d=values(item)
    conn.execute('''INSERT INTO ad_settings(id,domain,netbios,computer,dns_servers,preferred_dc)
        VALUES(1,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET domain=excluded.domain,
        netbios=excluded.netbios,computer=excluded.computer,dns_servers=excluded.dns_servers,
        preferred_dc=excluded.preferred_dc''',
        (d['domain'],d['netbios'],d['computer'],json.dumps(d['dns_servers']),d['preferred_dc']))
    return read(conn)

def remove(conn):
    conn.execute('DELETE FROM ad_settings WHERE id=1')
    return read(conn)
