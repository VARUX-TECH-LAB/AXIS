import os,sys,pathlib,subprocess,socket,time,json
import pymysql
repo=pathlib.Path('<repo>')
work=pathlib.Path(__file__).resolve().parent
out=work/'startup-threeway-evidence';out.mkdir(exist_ok=True)
keys=work/'startup-threeway-keys'
if not keys.exists():subprocess.run([str(repo/'target/debug/axis-evidence-keygen'),'--out',str(keys)],check=True,stdout=subprocess.DEVNULL)
key=next(keys.glob('*.private.*'),None)
if key is None:
 candidates=[p for p in keys.iterdir() if 'private' in p.name]
 assert len(candidates)==1,candidates
 key=candidates[0]
port=int(subprocess.check_output(['docker','port','axis-parse-state-startup-check','3306/tcp'],text=True).strip().rsplit(':',1)[1])
for _ in range(55):
 try:
  admin=pymysql.connect(host='127.0.0.1',port=port,user='root',password='root',autocommit=True);break
 except pymysql.Error:time.sleep(1)
else:raise RuntimeError('disposable MySQL did not become ready')
with admin.cursor() as c:
 c.execute("CREATE USER IF NOT EXISTS 'axis_meta'@'%' IDENTIFIED BY 'axis_meta_pass_2026'")
 c.execute("GRANT SELECT ON *.* TO 'axis_meta'@'%'")
 c.execute("GRANT TRIGGER ON testdb.* TO 'axis_meta'@'%'")
 c.execute('SELECT VERSION(), @@GLOBAL.sql_mode, @@GLOBAL.init_connect');facts=c.fetchone()
subprocess.run(['docker','exec','axis-parse-state-startup-check','mysql','--protocol=TCP','--get-server-public-key','-h127.0.0.1','-utestuser','-ptestpass','testdb','-e','SELECT 1'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
base_env=os.environ.copy()
for k in ['AXIS_MYSQL_ENGINE_SAFETY','AXIS_MYSQL_INTROSPECTION_USER','AXIS_MYSQL_INTROSPECTION_PASSWORD','AXIS_MYSQL_APPROVAL_TTY']:
 base_env.pop(k,None)
results={'mysql_facts':facts,'upstream_port':port,'cases':[]}
for name,creds,mode in [('missing_credentials',False,'STRICT_TRANS_TABLES'),('global_nbe',True,'NO_BACKSLASH_ESCAPES,STRICT_TRANS_TABLES'),('neutral',True,'STRICT_TRANS_TABLES')]:
 with admin.cursor() as c:c.execute('SET GLOBAL sql_mode=%s',(mode,))
 with socket.socket() as sock:
  sock.bind(('127.0.0.1',0));listen=sock.getsockname()[1]
 env=base_env.copy()
 if creds:env.update(AXIS_MYSQL_INTROSPECTION_USER='axis_meta',AXIS_MYSQL_INTROSPECTION_PASSWORD='axis_meta_pass_2026')
 cmd=[str(repo/'target/debug/axis-mysql-tap'),f'127.0.0.1:{listen}',f'127.0.0.1:{port}',str(out/(name+'.wal')),str(key)]
 log=(out/(name+'.log')).open('w')
 proc=subprocess.Popen(cmd,cwd=work,env=env,stdout=log,stderr=subprocess.STDOUT)
 result={'case':name,'credentials_configured':creds,'global_sql_mode':mode}
 try:
  if not creds:
   proc.wait(timeout=8);log.flush();msg=(out/(name+'.log')).read_text()
   result.update(exit_code=proc.returncode,refused_before_listening=proc.returncode!=0 and 'refusing to start' in msg and 'listening on' not in msg,error=msg.strip())
   assert result['refused_before_listening'],result
  else:
   for _ in range(80):
    log.flush()
    if 'listening on' in (out/(name+'.log')).read_text():break
    assert proc.poll() is None,'binary exited before listening'
    time.sleep(.1)
   else:raise RuntimeError('listener timeout')
   conn=None
   try:
    conn=pymysql.connect(host='127.0.0.1',port=listen,user='testuser',password='testpass',database='testdb',autocommit=True,ssl_disabled=True,connect_timeout=3,read_timeout=3)
    with conn.cursor() as c:
     c.execute('SELECT 1');row=c.fetchone()
     if name=='global_nbe':raise AssertionError('unsafe GLOBAL mode accepted SELECT')
     assert row==(1,),row
     passed=[]
     for sql in ["SET sql_mode='STRICT_TRANS_TABLES'",'SET NAMES utf8mb4','SET autocommit=0']:
      c.execute(sql);passed.append(sql)
     result.update(session_allowed=True,select_1=row,legitimate_statements_passed=passed)
   except pymysql.Error as e:
    if name!='global_nbe':raise
    assert 'parse_state_startup_gate' in str(e),str(e)
    result.update(session_rejected=True,error=str(e))
   finally:
    if conn:conn.close()
 finally:
  if proc.poll() is None:proc.terminate();proc.wait(timeout=5)
  log.close()
 results['cases'].append(result)
 (out/'results.json').write_text(json.dumps(results,indent=2)+'\n')
 print(name,json.dumps(result),flush=True)
admin.close()
