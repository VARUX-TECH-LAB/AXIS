"""Isolated Unix-socket PostgreSQL proof; always stop and remove cluster."""
from pathlib import Path
import json
import subprocess,tempfile
with tempfile.TemporaryDirectory(prefix='axis-8b0-pg-') as t:
 root=Path(t); sock=root/'socket';sock.mkdir();data=root/'data'
 subprocess.run(['initdb','-D',str(data),'-A','trust','--no-locale'],check=True)
 started=False
 try:
  subprocess.run(['pg_ctl','-D',str(data),'-l',str(root/'server.log'),'-o',f"-c listen_addresses='' -k {sock}",'-w','start'],check=True);started=True
  sql='''
SELECT version(); SHOW listen_addresses; SHOW search_path;
CREATE ROLE axis_probe LOGIN;
SELECT nspname,nspacl,has_schema_privilege('axis_probe','public','CREATE') AS ordinary_user_can_create FROM pg_namespace WHERE nspname='public';
CREATE FUNCTION public.lower(varchar) RETURNS text LANGUAGE sql AS $$ SELECT 'SHADOW:' || $1 $$;
SET search_path=public;
SELECT lower('x'::varchar) AS unqualified_varchar, pg_catalog.lower('X'::varchar) AS qualified_varchar, lower('X'::text) AS unqualified_text;
SET search_path="$user", public;
SELECT lower('x'::varchar) AS user_public_varchar;
CREATE SEQUENCE axis_probe_sequence;
CREATE TABLE accounts(id integer);
INSERT INTO accounts VALUES(1);
BEGIN;
SELECT nextval('axis_probe_sequence'),currval('axis_probe_sequence'),lastval();
ROLLBACK;
SELECT last_value,is_called FROM axis_probe_sequence;
SELECT count(*) AS table_rows FROM accounts;
SELECT currval('axis_probe_sequence'),lastval();
'''
  sql+="""
SET search_path=public;
CREATE TABLE function_gate_feedback(message text);
BEGIN;
INSERT INTO function_gate_feedback VALUES (set_config('search_path','private',false));
SELECT current_setting('search_path') AS values_effect;
ROLLBACK;
BEGIN;
UPDATE accounts SET id=id RETURNING set_config('search_path','private',false);
SELECT current_setting('search_path') AS returning_effect;
ROLLBACK;
"""
  names=list(json.loads((Path(__file__).resolve().parent/'native-list.json').read_text()))
  quoted=','.join("'"+n+"'" for n in names)
  sql+=f"SELECT p.proname, p.oid::regprocedure, l.lanname, p.provolatile, p.prosecdef FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace JOIN pg_language l ON l.oid=p.prolang WHERE n.nspname='pg_catalog' AND p.proname IN ({quoted}) ORDER BY p.proname,p.oid;\n"
  sql+=f"SELECT name AS missing_native FROM unnest(ARRAY[{quoted}]) name WHERE NOT EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='pg_catalog' AND p.proname=name);\n"
  r=subprocess.run(['psql','-X','-a','-h',str(sock),'-d','postgres','-v','ON_ERROR_STOP=1'],input=sql,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
  print(r.stdout,flush=True);print(f'PSQL_EXIT_CODE={r.returncode}',flush=True)
 finally:
  if started:subprocess.run(['pg_ctl','-D',str(data),'-m','immediate','-w','stop'],check=True)
