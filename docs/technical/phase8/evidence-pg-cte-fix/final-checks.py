from pathlib import Path
import os,subprocess
out=Path('docs/technical/phase8/evidence-pg-cte-fix')
env=os.environ.copy();env['PATH']='/tmp/axis-cte-fix-python/bin:'+env['PATH']
def run(name,command):
 with (out/name).open('w') as f:
  f.write('COMMAND: '+' '.join(command)+'\n');f.flush()
  code=subprocess.run(command,stdout=f,stderr=subprocess.STDOUT,env=env).returncode
  f.write(f'\nEXIT_CODE={code}\n')
 print(name+' EXIT_CODE='+str(code),flush=True)
 return code
classifier=Path('src/gate/classifier.rs');saved=classifier.read_bytes()
try:
 edited=saved.decode().replace('&& pg_has_write_cte(node)?;', '&& false; // temporary negative control: helper call removed')
 assert edited!=saved.decode();classifier.write_text(edited)
 assert run('18-negative-integration.txt',['cargo','test','--test','pg_dml_write_cte','--','--nocapture','--test-threads=1'])==101
 assert run('18-negative-wire.txt',['cargo','test','--lib','pg_cte_','--','--nocapture'])==101
finally:
 classifier.write_bytes(saved)
 assert classifier.read_bytes()==saved
 print('RESTORED byte-for-byte',flush=True)
for name,command in [
 ('19-positive-integration.txt',['cargo','test','--test','pg_dml_write_cte','--','--nocapture','--test-threads=1']),
 ('19-positive-probe.txt',['cargo','test','--test','pg_dml_write_cte','pg_write_cte_probe','--','--ignored','--nocapture']),
 ('19-positive-wire.txt',['cargo','test','--lib','pg_cte_','--','--nocapture']),
 ('20-identity.txt',['cargo','test','-p','axis-policy','--test','phase5a3_identity','--','--nocapture']),
 ('21-golden-pg-after.txt',['cargo','test','--test','golden_decision_corpus','golden_pg_','--','--nocapture']),
 ('21-golden-mysql-after.txt',['cargo','test','-p','protocol-mysql','--test','golden_decision_corpus','--','--nocapture']),
 ('22-fmt.txt',['cargo','fmt','--all','--','--check']),
 ('22-clippy-final.txt',['cargo','clippy','--locked','--workspace','--','-D','warnings']),
]:
 assert run(name,command)==0
