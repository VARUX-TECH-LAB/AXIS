from pathlib import Path
import os, subprocess, sys
phase=sys.argv[1]
out=Path('docs/technical/phase7/evidence-7c')
env=os.environ.copy();env['PATH']='/home/vl3/Masaüstü/AXİS.OSS/release-work/venv/bin:'+env['PATH']
commands=[('fmt',['cargo','fmt','--all','--','--check']),('clippy',['cargo','clippy','--locked','--workspace','--','-D','warnings']),('workspace',['cargo','test','--locked','--workspace','--no-fail-fast']),('historical',['cargo','test','--locked','--test','audit_historical_fixture','--','--nocapture']),('fixed-wal',['cargo','test','--locked','-p','axis-audit','fixed_wal_bytes','--','--nocapture'])]
for name, cmd in commands:
 p=out/f'{phase}-{name}.txt'
 with p.open('w') as f:
  f.write('$ '+' '.join(cmd)+'\n');f.flush();r=subprocess.run(cmd,stdout=f,stderr=subprocess.STDOUT,env=env);f.write(f'\nEXIT={r.returncode}\n')
 print(phase,name,'EXIT',r.returncode,flush=True)
 if r.returncode: sys.exit(r.returncode)
