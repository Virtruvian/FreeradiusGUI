"""Read the isolated runtime heartbeat. The UI has read-only access."""
import json
import time
from pathlib import Path

STATUS_FILE = Path('/run/freeradiusui-status/status.json')
MAX_AGE = 90

def read_status():
    unknown = {'status':'unknown','checked_at':None}
    try:
        with STATUS_FILE.open('rb') as f:
            raw = f.read(1025)
        if len(raw) > 1024:
            return unknown
        value = json.loads(raw)
    except FileNotFoundError:
        return {'status':'not_connected','checked_at':None}
    except (OSError, ValueError, UnicodeError):
        return unknown
    if not isinstance(value, dict):
        return unknown
    stamp = value.get('checked_at')
    status = value.get('status')
    if type(stamp) is not int or not 0 < stamp < 253402300800 or status not in ('starting','healthy','unhealthy'):
        return unknown
    age = time.time() - stamp
    if age < -5 or age > MAX_AGE:
        return {'status':'stale','checked_at':stamp if age >= 0 else None}
    return {'status':status,'checked_at':stamp}
