"""Collect SQL literal candidates, then delegate to the project's pg_query parser.
Incomplete/dynamic fragments are reported, never counted as parsed SQL.
"""
from pathlib import Path
import ast,json,re,subprocess,os,hashlib
HERE=Path(__file__).resolve().parent
rows=[]
def add(source,s):
 if isinstance(s,str) and re.match(r'(?is)^\s*(select|insert|update|delete|with|do|create|set|alter|explain)\b',s):
  rows.append({'source':source,'sql':s})
for f in [*Path('tests').rglob('*'),Path('src/gate/classifier.rs'),Path('src/gate/ast_normalizer.rs'),Path('src/pgwire/tests.rs')]:
 if not f.is_file() or 'mysql' in str(f) or 'audit-' in str(f):continue
 if f.suffix not in ['.rs','.py','.java','.js','.sql','.jsonl']:continue
 text=f.read_text()
 if f.suffix=='.sql':add(str(f),text)
 elif f.suffix=='.jsonl':
  def walk(v,source):
   if isinstance(v,dict):
    for x in v.values():walk(x,source)
   elif isinstance(v,list):
    for x in v:walk(x,source)
   else:add(source,v)
  for i,line in enumerate(text.splitlines(),1):
   try:
    obj=json.loads(line)
    if obj.get('protocol')=='mysql':continue
    walk(obj,f'{f}:{i}')
   except ValueError:pass
 elif f.suffix=='.py':
  for n in ast.walk(ast.parse(text)):
   if isinstance(n,ast.Constant) and isinstance(n.value,str):add(f'{f}:{n.lineno}',n.value)
 else:
  for m in re.finditer(r'"((?:[^"\\]|\\.)*)"',text):
   try:s=json.loads('"'+m.group(1)+'"')
   except ValueError:continue
   if f.suffix=='.java':s=s.replace('?','$1')
   add(f'{f}:{text[:m.start()].count(chr(10))+1}',s)
# Native driver implementation queries, not hypothetical pg_get_* names.
import asyncpg.introspection as intro
for name,value in vars(intro).items():
 if isinstance(value,str):add('asyncpg.introspection.'+name,value)
(HERE/'sql-source-candidates-complete.json').write_text(json.dumps(rows,indent=2)+'\n')
print('SQL_CANDIDATES',len(rows))
print('ASYNCPG_VERSION',__import__('asyncpg').__version__)
print('ASYNCPG_INTROSPECTION_SHA256',hashlib.sha256(Path(intro.__file__).read_bytes()).hexdigest())
