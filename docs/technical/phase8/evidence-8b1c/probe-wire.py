#!/usr/bin/env python3
"""Capture raw PG v3 frames; requires the local throwaway fixture only."""
import argparse,json,socket,struct
from pathlib import Path
parser=argparse.ArgumentParser();parser.add_argument('--role',default='axis_owner');parser.add_argument('--output',default='pg18-search-path-repro');args=parser.parse_args()
ev=Path(__file__).resolve().parent;fixture=json.loads((ev/'fixture-runtime.json').read_text())
s=socket.socket(socket.AF_UNIX);s.settimeout(10);s.connect(str(Path(fixture['socket'])/('.s.PGSQL.'+str(fixture['port']))))
payload=struct.pack('!I',196608)+b'user\0'+args.role.encode()+b'\0database\0axis_shadow\0application_name\0axis-8b1c-wire-probe\0\0';s.sendall(struct.pack('!I',len(payload)+4)+payload)
lines=[];raw=bytearray()
def read(n):
    result=b''
    while len(result)<n:
        chunk=s.recv(n-len(result))
        if not chunk:raise RuntimeError('EOF')
        result+=chunk
    return result
def cycle(label):
    lines.append('\nCYCLE '+label);statuses=[]
    while True:
        tag=read(1);length=read(4);p=read(struct.unpack('!I',length)[0]-4);raw.extend(tag+length+p)
        lines.append(f'{tag.decode()} length={len(p)+4} payload_hex={p.hex()} payload={p!r}')
        if tag==b'S':statuses.append(p.split(b'\0')[0].decode())
        if tag==b'Z':break
    lines.append('PARAMETER_STATUS_NAMES='+json.dumps(statuses))
cycle('startup role='+args.role)
for sql in ['SELECT version()','SHOW search_path','SELECT current_user, current_schemas(true)', 'SET search_path=pg_catalog,public', 'BEGIN', 'SET LOCAL search_path=public', 'ROLLBACK','RESET search_path', "SELECT set_config('search_path','public',false)", 'RESET ALL','DISCARD ALL','SHOW search_path']:
    p=sql.encode()+b'\0';s.sendall(b'Q'+struct.pack('!I',len(p)+4)+p);cycle(sql)
s.sendall(b'X'+struct.pack('!I',4));s.close()
(ev/(args.output+'.txt')).write_text('\n'.join(lines)+'\n');(ev/(args.output+'.bin')).write_bytes(raw)
print('\n'.join(lines))
