"""Run checks with raw stdout and explicit exit; restore negative mutation always."""
from pathlib import Path
import os,subprocess,hashlib,json
HERE=Path(__file__).resolve().parent
ENV=dict(os.environ,PATH='/tmp/axis-8b0-python/bin:'+os.environ['PATH'])
def run(name,args):
 with (HERE/name).open('w') as out:
  out.write('$ '+' '.join(args)+'\n');out.flush()
  r=subprocess.run(args,stdout=out,stderr=subprocess.STDOUT,env=ENV)
  out.write(f'\nEXIT_CODE={r.returncode}\n')
 return r.returncode
if __name__=='__main__':
 run('gate-final.txt',['cargo','test','--test','pg_function_gate','--','--nocapture','--include-ignored'])
 run('wire-final.txt',['cargo','test','--lib','pg_function_','--','--nocapture'])
 path=Path('src/gate/classifier.rs');original=path.read_bytes()
 needle=b'let (set_config_signals, has_function_call) = scan_function_calls(node)?;'
 assert original.count(needle)==1
 try:
  path.write_bytes(original.replace(needle,b'let (set_config_signals, has_function_call) = (Vec::<String>::new(), false);'))
  run('negative-gate.txt',['cargo','test','--test','pg_function_gate','--','--nocapture'])
  run('negative-wire.txt',['cargo','test','--lib','pg_function_','--','--nocapture'])
 finally:
  path.write_bytes(original)
  (HERE/'negative-restored.json').write_text(json.dumps({'restored_byte_equal':path.read_bytes()==original,'sha256':hashlib.sha256(original).hexdigest()},indent=2)+'\n')
 run('gate-restored.txt',['cargo','test','--test','pg_function_gate'])
 run('wire-restored.txt',['cargo','test','--lib','pg_function_','--','--nocapture'])
 run('workspace-02.txt',['cargo','test','--workspace'])
 run('fmt.txt',['cargo','fmt','--all','--','--check'])
 run('clippy.txt',['cargo','clippy','--locked','--workspace','--','-D','warnings'])
 run('identity.txt',['cargo','test','-p','axis-policy','--test','phase5a3_identity','--','--nocapture'])
 run('golden-mysql.txt',['cargo','test','-p','protocol-mysql','--test','golden_decision_corpus','--','--nocapture'])
