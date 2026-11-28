"""Render bounded, typed EAP-TLS policy rules. No arbitrary unlang input."""
import re

IDENTITY=re.compile(r'[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}')
FIELDS={'priority','identity','action','enabled','vlan_id'}

def render(rules):
    if not isinstance(rules,list) or len(rules)>256:
        raise ValueError('Invalid policy rule count')
    priorities=set()
    for r in rules:
        if not isinstance(r,dict) or set(r)!=FIELDS:
            raise ValueError('Invalid rule fields')
        p,i,a,e,v=(r[k] for k in ('priority','identity','action','enabled','vlan_id'))
        if type(p) is not int or not 1<=p<=10000 or p in priorities:
            raise ValueError('Invalid priority')
        priorities.add(p)
        if not isinstance(i,str) or not IDENTITY.fullmatch(i) or i.upper()=='DEFAULT':
            raise ValueError('Invalid identity')
        if a not in ('allow','deny') or type(e) is not bool:
            raise ValueError('Invalid decision')
        if v is not None and (a!='allow' or type(v) is not int or not 1<=v<=4094):
            raise ValueError('Invalid VLAN')
    out=['server freeradiusui_eap_deny {','    authorize {']
    enabled=sorted((r for r in rules if r['enabled']),key=lambda r:r['priority'])
    for n,r in enumerate(enabled):
        i=r['identity']
        branch='if' if n==0 else 'elsif'
        out.append(f'        {branch} (&User-Name == "{i}" && &TLS-Client-Cert-Common-Name == "{i}") {{')
        decision='Accept' if r['action']=='allow' else 'Reject'
        out.extend(['            update control {',f'                &Auth-Type := {decision}','            }'])
        if r['vlan_id'] is not None:
            out.extend(['            update reply {',
                        '                &Tunnel-Type := 13',
                        '                &Tunnel-Medium-Type := 6',
                        f'                &Tunnel-Private-Group-Id := "{r["vlan_id"]}"',
                        '            }'])
        out.append('        }')
    if enabled:
        out.extend(['        else {','            update control {','                &Auth-Type := Reject','            }','        }'])
    else:
        out.extend(['        update control {','            &Auth-Type := Reject','        }'])
    return '\n'.join(out+['    }','}'])+'\n'

def final_vlan_matches(log,expected,reply):
    # Only the actual outer Sent Access-* block, not inner policy debug output.
    packet=re.compile(r'(?m)^(\(\d+\))\s+Sent Access-(Accept|Reject)\b[^\n]*$')
    hits=list(packet.finditer(log))
    if not hits or hits[-1].group(2).lower()!=reply:
        return False
    last=hits[-1]
    attrs=[]
    pattern=re.compile(r'^'+re.escape(last.group(1))+r'\s+(Tunnel-Type|Tunnel-Medium-Type|Tunnel-Private-Group-Id)(?::(\d+))?\s*=\s*(.*?)\s*$')
    for line in log[last.end():].splitlines():
        if line.startswith(last.group(1)):
            m=pattern.fullmatch(line)
            if m:
                attrs.append((m.group(1),int(m.group(2) or 0),m.group(3).strip('"')))
    if expected is None:
        return not attrs
    if len(attrs)!=3 or len({a[1] for a in attrs})!=1:
        return False
    values={a[0]:a[2] for a in attrs}
    return (values.get('Tunnel-Type') in ('VLAN','13') and
            values.get('Tunnel-Medium-Type') in ('IEEE-802','6') and
            values.get('Tunnel-Private-Group-Id')==str(expected))

def self_test():
    rule={'priority':100,'identity':'lab-client','action':'allow','enabled':True,'vlan_id':100}
    deny={**rule,'priority':10,'action':'deny','vlan_id':None}
    disabled={**rule,'priority':5,'enabled':False,'identity':'disabled-client'}
    out=render([rule,disabled,deny])
    assert out.index('Auth-Type := Reject')<out.index('Auth-Type := Accept')
    assert 'elsif' in out and 'disabled-client' not in out
    assert 'Tunnel-Private-Group-Id := "100"' in out
    assert 'Accept' not in render([])
    for bad in ([rule,rule],[{**rule,'identity':'x"\\nreject'}],[{**rule,'vlan_id':4095}],[{**deny,'vlan_id':100}]):
        try: render(bad)
        except ValueError: pass
        else: raise AssertionError('Invalid rule accepted')
    log='(3)   Tunnel-Private-Group-Id = "999"\n(3) Sent Access-Accept Id 3\n(3)   Tunnel-Type:0 = VLAN\n(3)   Tunnel-Medium-Type:0 = IEEE-802\n(3)   Tunnel-Private-Group-Id:0 = "100"\n'
    assert final_vlan_matches(log,100,'accept')
    assert not final_vlan_matches(log,999,'accept')
    assert not final_vlan_matches(log,None,'accept')
    assert not final_vlan_matches(log.replace('Medium-Type:0','Medium-Type:1'),100,'accept')
    assert final_vlan_matches('(2) Sent Access-Reject Id 2\n',None,'reject')
    assert not final_vlan_matches('(2)   Tunnel-Type = VLAN\n',100,'accept')
    print('EAP policy renderer self-test: OK')

if __name__=='__main__':
    self_test()
