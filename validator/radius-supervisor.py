"""Isolated runtime controller. No arbitrary commands, paths or directives."""
import grp
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import runpy
import secrets
import signal
import socket
import socketserver
import struct
import subprocess
import tempfile
import time

grammar=runpy.run_path('/usr/local/bin/validation-worker.py')
CONFIG=Path('/etc/freeradius/3.0')
STATE=Path('/var/lib/freeradiusui-state/active.json')
SOCKET=Path('/run/freeradiusui-activation/activate.sock')
HEALTH=Path('/run/freeradiusui/health-secret')
BASE={'clients.conf':grammar['CLIENT_HEADER'],'authorize':grammar['USER_HEADER']}
MAX_REQUEST=1024*1024
MAX_VERSION=2**63-1

def digest(files):
    return hashlib.sha256(json.dumps(files,sort_keys=True,ensure_ascii=True,separators=(',',':')).encode()).hexdigest()

def allowed(files):
    if not grammar['allowed'](files):
        return False
    for m in grammar['CLIENT'].finditer(files['clients.conf']):
        name,_,address,_=m.groups()
        net=ipaddress.ip_network(address)
        if name.lower()=='local_health' or (net.version==4 and net.overlaps(ipaddress.ip_network('127.0.0.0/8'))) or (net.version==6 and ipaddress.ip_address('::1') in net):
            return False
    for m in grammar['USER'].finditer(files['authorize']):
        if m.group(1).lower()=='freeradiusui-health-probe':
            return False
    return True

def valid_record(record):
    return (isinstance(record,dict) and set(record)=={'version','files'} and
            type(record['version']) is int and 0<=record['version']<=MAX_VERSION and
            allowed(record['files']) and (record['version']!=0 or record['files']==BASE))

def publish(status):
    subprocess.run(['/usr/local/bin/radius-status',status],check=True,timeout=3,
                   stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

def atomic_state(record):
    # The previous committed record remains intact until the atomic rename.
    fd,tmp=tempfile.mkstemp(prefix='.active.',dir=STATE.parent)
    try:
        with os.fdopen(fd,'w',encoding='utf-8') as f:
            json.dump(record,f,sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp,STATE)
        try:
            dfd=os.open(STATE.parent,os.O_RDONLY|os.O_DIRECTORY)
            try: os.fsync(dfd)
            finally: os.close(dfd)
        except OSError:
            print('Runtime state directory fsync failed',flush=True)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

class Runtime:
    def __init__(self):
        self.child=None
        self.stopping=False
        self.current={'version':0,'files':BASE}
        self.secret=secrets.token_hex(32)

    def alive(self):
        return self.child is not None and self.child.poll() is None

    def stop(self):
        if self.alive():
            self.child.terminate()
            try: self.child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.child.kill()
                self.child.wait(timeout=5)
        self.child=None

    def install(self,record):
        # Only called with the daemon stopped. Never overwrite live files.
        if self.alive() or not valid_record(record):
            raise ValueError('Unsafe candidate')
        files=record['files']
        health=('client local_health {\n    ipaddr = 127.0.0.1\n'
                f'    secret = {self.secret}\n'
                '    require_message_authenticator = yes\n    limit_proxy_state = yes\n}\n')
        gid=grp.getgrnam('freerad').gr_gid
        for path,text in ((CONFIG/'clients.conf',files['clients.conf']+health),
                          (CONFIG/'mods-config/files/authorize',files['authorize'])):
            path.write_text(text,encoding='utf-8')
            os.chown(path,0,gid)
            os.chmod(path,0o640)
        subprocess.run(['freeradius','-XC'],check=True,timeout=20,
                       stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

    def start(self,record):
        publish('starting')
        self.install(record)
        self.child=subprocess.Popen(['freeradius','-f'],stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        for _ in range(3):
            time.sleep(1)
            if not self.alive(): break
            result=subprocess.run(['/usr/local/bin/radius-health'],timeout=7,
                                  stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            if result.returncode==0 and self.alive():
                return
        raise RuntimeError('Runtime health failed')

    def boot(self):
        STATE.parent.mkdir(parents=True,exist_ok=True)
        STATE.parent.chmod(0o700)
        HEALTH.parent.mkdir(parents=True,exist_ok=True)
        HEALTH.parent.chmod(0o700)
        HEALTH.write_text(self.secret+'\n',encoding='ascii')
        HEALTH.chmod(0o600)
        if STATE.exists():
            if STATE.stat().st_size>MAX_REQUEST*2: raise ValueError('Invalid state size')
            self.current=json.loads(STATE.read_text(encoding='utf-8'))
        if not valid_record(self.current):
            raise ValueError('Invalid persisted state')
        self.start(self.current)

    def result(self,status):
        return {'status':status,'active_version':self.current['version'] if self.alive() else None,
                'digest':digest(self.current['files']) if self.alive() else None}

    def apply(self,request):
        if set(request)!={'action','version','expected_version','files'}:
            return self.result('rejected')
        record={'version':request['version'],'files':request['files']}
        if not valid_record(record) or type(request['expected_version']) is not int:
            return self.result('rejected')
        if not self.alive() or request['expected_version']!=self.current['version']:
            return self.result('conflict')
        if record==self.current:
            return self.result('applied')
        previous=self.current
        try:
            self.stop()
            self.start(record)
            atomic_state(record)
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
            try:
                self.stop()
                self.start(previous)
                print('Activation failed; previous runtime restored',flush=True)
                return self.result('rolled_back')
            except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
                self.stop()
                self.stopping=True
                print('Activation and recovery failed; runtime stopping',flush=True)
                return self.result('error')
        self.current=record
        print('Isolated RADIUS candidate activated: version '+str(record['version']),flush=True)
        return self.result('applied')

class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(5)
        # Linux peer credentials; only the UI service account may use this socket.
        _,uid,_=struct.unpack('3i',self.connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))
        if uid!=10001: return
        try:
            raw=self.rfile.readline(MAX_REQUEST+1)
            if len(raw)>MAX_REQUEST or not raw.endswith(b'\n'): return
            request=json.loads(raw)
            if not isinstance(request,dict): return
            runtime=self.server.runtime
            if request=={'action':'status'}:
                result=runtime.result('ready' if runtime.alive() else 'error')
            elif request.get('action')=='activate':
                result=runtime.apply(request)
            else:
                result=runtime.result('rejected')
            self.wfile.write(json.dumps(result).encode()+b'\n')
        except (OSError,ValueError,TypeError):
            pass

class Server(socketserver.UnixStreamServer):
    def handle_error(self,request,client_address):
        print('Runtime request failed (details suppressed)',flush=True)

def main():
    os.umask(0o077)
    runtime=Runtime()
    def shutdown(signum,frame):
        runtime.stopping=True
    signal.signal(signal.SIGTERM,shutdown)
    signal.signal(signal.SIGINT,shutdown)
    try:
        runtime.boot()
        SOCKET.parent.mkdir(parents=True,exist_ok=True)
        SOCKET.parent.chmod(0o755)
        SOCKET.unlink(missing_ok=True)
        with Server(str(SOCKET),Handler) as server:
            server.runtime=runtime
            server.timeout=1
            os.chown(SOCKET,10001,0)
            SOCKET.chmod(0o600)
            print('Isolated RADIUS activation controller ready',flush=True)
            while not runtime.stopping and runtime.alive():
                server.handle_request()
        if not runtime.stopping: return 1
        return 0
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
        print('Runtime startup failed (details suppressed)',flush=True)
        return 1
    finally:
        runtime.stop()
        try: SOCKET.unlink(missing_ok=True)
        except OSError: pass
        try: publish('unhealthy')
        except (OSError,subprocess.SubprocessError): pass

if __name__=='__main__':
    raise SystemExit(main())
