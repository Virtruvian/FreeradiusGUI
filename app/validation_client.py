"""Narrow Unix socket client; never logs config or accepts worker error text."""
import json
import re
import socket

SOCKET='/run/freeradiusui-validation/validate.sock'

def validate_files(files):
    raw=json.dumps(files,ensure_ascii=True).encode()+b'\n'
    if len(raw)>1024*1024:
        raise ValueError('Candidate too large')
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
        conn.settimeout(30)
        conn.connect(SOCKET)
        conn.sendall(raw)
        with conn.makefile('rb') as stream:
            reply=stream.readline(1025)
    result=json.loads(reply)
    if not isinstance(result,dict) or result.get('status') not in ('valid','invalid'):
        raise ValueError('Validation unavailable')
    if files.get('action')=='combined_eap_check' and result.get('scope')!='combined_eap_check':
        raise ValueError('Combined validator upgrade required')
    engine=result.get('engine')
    if not isinstance(engine,str) or not re.fullmatch(r'[A-Za-z0-9.+:~_-]{1,100}',engine):
        raise ValueError('Invalid engine version')
    return result['status'],engine
