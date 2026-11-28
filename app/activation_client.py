"""Restricted runtime RPC; no raw worker diagnostics are returned."""
import hashlib
import json
import re
import socket

SOCKET='/run/freeradiusui-activation/activate.sock'

def digest(files):
    return hashlib.sha256(json.dumps(files,sort_keys=True,ensure_ascii=True,separators=(',',':')).encode()).hexdigest()

def request(payload,timeout=100):
    raw=json.dumps(payload,ensure_ascii=True).encode()+b'\n'
    if len(raw)>1024*1024: raise ValueError('Candidate too large')
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
        conn.settimeout(timeout)
        conn.connect(SOCKET)
        conn.sendall(raw)
        with conn.makefile('rb') as stream:
            result=json.loads(stream.readline(2049))
    if not isinstance(result,dict) or result.get('status') not in ('ready','applied','rolled_back','rejected','conflict','error'):
        raise ValueError('Invalid runtime response')
    version=result.get('active_version')
    fingerprint=result.get('digest')
    if version is not None and (type(version) is not int or version<0 or not isinstance(fingerprint,str) or not re.fullmatch('[a-f0-9]{64}',fingerprint)):
        raise ValueError('Invalid runtime version')
    return {'status':result['status'],'active_version':version,'digest':fingerprint if version is not None else None,'supports_eap':result.get('supports_eap') is True}
