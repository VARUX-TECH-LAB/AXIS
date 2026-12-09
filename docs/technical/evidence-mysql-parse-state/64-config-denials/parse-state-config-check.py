import pathlib,subprocess,os,socket,time,json
import pymysql
work=pathlib.Path(__file__).resolve().parent
repo=pathlib.Path('<repo>')
out=work/'parse-state-config-evidence';out.mkdir(exist_ok=True)
key=next(p for p in (work/'startup-threeway-keys').iterdir() if 'private' in p.name)
with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
env=os.environ.copy();env.update(AXIS_MYSQL_ENGINE_SAFETY='on',AXIS_MYSQL_INTROSPECTION_USER='axis_meta',AXIS_MYSQL_INTROSPECTION_PASSWORD='axis_meta_pass_2026');env.pop('AXIS_MYSQL_APPROVAL_TTY',None)
log=(out/'tap.log').open('w')
proc=subprocess.Popen([str(repo/'target/debug/axis-mysql-tap'),f'127.0.0.1:{port}','127.0.0.1:3307',str(out/'audit.wal'),str(key)],cwd=work,env=env,stdout=log,stderr=subprocess.STDOUT)
results=[]
try:
 for _ in range(80):
  log.flush()
  if 'listening on' in (out/'tap.log').read_text():break
  assert proc.poll() is None
  time.sleep(.1)
 else:raise RuntimeError('listener timeout')
 def connect(charset='utf8mb4'):
  return pymysql.connect(host='127.0.0.1',port=port,user='testuser',password='testpass',database='testdb',autocommit=True,charset=charset,ssl_disabled=True,connect_timeout=3,read_timeout=3)
 for sql in [
  "SET sql_mode='NO_BACKSLASH_ESCAPES'", "SET SESSION sql_mode='ANSI_QUOTES'", "SET LOCAL sql_mode='IGNORE_SPACE'", "SET sql_mode='ANSI'", "SET sql_mode='PIPES_AS_CONCAT'", "SET sql_mode='HIGH_NOT_PRECEDENCE'", "SET sql_mode='STRICT_TRANS_TABLES,NO_BACKSLASH_ESCAPES'", "SET @@session.sql_mode='NO_BACKSLASH_ESCAPES'", "SET sql_mode=DEFAULT", "SET GLOBAL sql_mode='STRICT_TRANS_TABLES'", "SET NAMES gbk", "SET NAMES ascii"]:
  conn=connect()
  try:
   with conn.cursor() as c:
    c.execute('SELECT @@session.sql_mode, @@character_set_client');before=c.fetchone()
    denied=False;error=None
    try:c.execute(sql)
    except pymysql.Error as e:denied=True;error=str(e)
    row={'sql':sql,'denied':denied,'error':error,'before':before}
    results.append(row);(out/'results.json').write_text(json.dumps(results,indent=2)+'\n')
    print(json.dumps(row),flush=True)
    assert denied,'STOP: restricted setting was accepted'
  finally:conn.close()
 for charset in ['gbk','ascii']:
  denied=False;error=None;conn=None
  try:conn=connect(charset)
  except pymysql.Error as e:denied=True;error=str(e)
  finally:
   if conn:conn.close()
  row={'handshake_charset':charset,'denied':denied,'error':error};results.append(row)
  (out/'results.json').write_text(json.dumps(results,indent=2)+'\n');print(json.dumps(row),flush=True)
  assert denied,'STOP: restricted handshake charset accepted'
finally:
 proc.terminate();proc.wait(timeout=5);log.close()
