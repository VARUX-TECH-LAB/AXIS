"""Check final evidence without changing production source."""
from pathlib import Path
from collections import Counter
import hashlib,json,re,subprocess,shutil
OUT=Path(__file__).resolve().parent;ROOT=OUT.parents[3]
def sha(data):return hashlib.sha256(data).hexdigest()
def counts(name):
 rows=re.findall(r'test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;',(OUT/name).read_text())
 assert rows,name
 return dict(zip(['passed','failed','ignored'],map(sum,zip(*(map(int,row) for row in rows)))))
status=json.loads((OUT/'final-status.json').read_text());assert len(status)==14 and all(code==0 for code in status.values()),status
names=['workspace-baseline.txt','workspace-c1.txt','workspace-c2-final.txt','workspace-final.txt','mysql-baseline.txt','mysql-c1.txt','mysql-final.txt','fault-final.txt','live-transport-final.txt','trybuild-rust195-audit.txt','trybuild-rust195-policy.txt','trybuild-rust195-protocol.txt']
totals={name:counts(name) for name in names};(OUT/'test-counts-final.json').write_text(json.dumps(totals,indent=2)+'\n')
for prefix in ['workspace','mysql']:
 def test_names(name):return Counter(re.findall(r'^test ([A-Za-z0-9_:]+) \.\.\.',(OUT/name).read_text(),re.M))
 before=test_names(prefix+'-baseline.txt');after=test_names(prefix+'-final.txt')
 delta={'added':list((after-before).elements()),'removed':list((before-after).elements())}
 # Only the obsolete legacy-site test is replaced by whole-relay tests.
 assert delta['removed']==['upstream_channel::tests::legacy_sites_preserve_bytes_in_both_states_and_phase_transitions'],delta
 assert totals[prefix+'-final.txt']['failed']==0
 assert totals[prefix+'-baseline.txt']['ignored']==totals[prefix+'-final.txt']['ignored']
 (OUT/(prefix+'-final-name-diff.json')).write_text(json.dumps(delta,indent=2)+'\n')
frozen=json.loads((OUT/'frozen-before.json').read_text());invariance={}
for name,expected in frozen.items():
 actual=sha((ROOT/name).read_bytes());assert actual==expected,name
 invariance[name]={'before_sha256':expected,'after_sha256':actual,'byte_equal':True}
assert (OUT/'pg-before.jsonl').read_bytes()==(OUT/'pg-final.jsonl').read_bytes()
invariance['pg_stdout']={'sha256':sha((OUT/'pg-final.jsonl').read_bytes()),'byte_equal':True}
actual=(OUT/'fixed-wal-final/fixed.wal').read_bytes();expected=(ROOT/'crates/axis-audit/tests/fixtures/fixed-before.wal').read_bytes();assert actual==expected
invariance['fixed_wal']={'sha256':sha(actual),'bytes':len(actual),'byte_equal':True}
versions=subprocess.check_output(['rg','-n','const .*VERSION','crates/axis-policy/src/effective_policy.rs','crates/axis-contract/src/effects.rs'],cwd=ROOT)
(OUT/'versions-final.txt').write_bytes(versions)
assert sorted((OUT/'versions-before.txt').read_bytes().replace(b'protocol-mysql-invariants/9',b'protocol-mysql-invariants/10').splitlines())==sorted(versions.splitlines())
invariance['versions']={'mysql':'/9 -> /10 exactly once in C1','others_unchanged':True}
pgdiff=subprocess.check_output(['git','diff','ee34c7d','--','src/pgwire'],cwd=ROOT);assert not pgdiff;(OUT/'pg-source-diff.txt').write_bytes(pgdiff)
result=subprocess.run(['rg','-n','LegacyForward|LegacySite|send_legacy','crates','src','tests','--glob','*.rs'],cwd=ROOT,stdout=subprocess.PIPE)
assert result.returncode==1 and not result.stdout;(OUT/'legacy-source-final.txt').write_bytes(result.stdout)
for name in ['axis-audit','axis-policy','protocol-mysql']:
 assert '#![forbid(unsafe_code)]' in (ROOT/f'crates/{name}/src/lib.rs').read_text()
for name in ['mint_handshake','mint_long_data']:
 assert f'pub fn {name}(' not in (ROOT/'crates/axis-policy/src/gate.rs').read_text()
classifier=(ROOT/'crates/protocol-mysql/src/execution_gate.rs').read_text();classifier=classifier[classifier.index('pub(crate) fn classify('):classifier.index('pub(crate) fn denied(')]
assert '_ =>' not in classifier
# Receipt issuance itself is exactly C0's concrete fsync-backed implementation.
def function_body(text,name):
 start=text.index('    pub fn '+name+'(');end=text.index('\n}',start)
 return text[start:end]
for filename,name in [('crates/axis-audit/src/logger.rs','commit_approval'),('crates/axis-policy/src/gate.rs','mint_approved')]:
 before=subprocess.check_output(['git','show',f'ee34c7d:{filename}'],cwd=ROOT).decode();after=(ROOT/filename).read_text()
 if name=='mint_approved':
  def body(text):
   a=text.index('pub fn mint_approved(');b=text.index('\n}',a);return text[a:b]
 else:body=lambda text:function_body(text,name)
 assert body(before)==body(after),name
 invariance[name]={'body_unchanged_from_C0':True,'sha256':sha(body(after).encode())}
(OUT/'invariance-final.json').write_text(json.dumps(invariance,indent=2)+'\n')
# Preserve current unit-fault public WALs outside ephemeral /tmp.
raw=(OUT/'fault-final.txt').read_text()
for label,path in re.findall(r'FAULT_WINDOW stage=(\w+)[^\n]* wal=(/tmp/[^\s]+)',raw)+re.findall(r'(UNUSED_APPROVAL)[^\n]* wal=(/tmp/[^\s]+)',raw):
 target=OUT/'fault-wals-final'/'windows'/label;target.mkdir(parents=True,exist_ok=True)
 for name in ['audit.wal','epochs.log']:shutil.copyfile(Path(path)/name,target/name)
manifest=[]
for wal in sorted((OUT/'fault-wals-final').rglob('audit.wal')):
 output=subprocess.run([str(ROOT/'target/debug/axis-audit-verify'),'--epochs',str(wal.parent/'epochs.log'),str(wal)],cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
 (wal.parent/'verify.txt').write_bytes(output.stdout);assert output.returncode==0,wal
 manifest.append({'wal':str(wal.relative_to(OUT)),'sha256':sha(wal.read_bytes()),'verify_exit':output.returncode})
(OUT/'fault-wals-final/manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
(OUT/'panic-final.txt').write_bytes(subprocess.check_output(['rg','-n',r'unwrap\(|expect\(|unreachable!|panic!','crates/protocol-mysql/src/tap.rs','crates/protocol-mysql/src/upstream_channel.rs'],cwd=ROOT))
(OUT/'mint-callers-final.txt').write_bytes(subprocess.check_output(['rg','-n',r'mint_approved\(|mint_handshake\(|mint_long_data\(|ApprovalReceipt \{','crates','src','--glob','*.rs'],cwd=ROOT))
print(json.dumps(totals,indent=2));print('Frozen bytes, one MySQL bump, C0 receipt bodies, source seals, named deltas and public fault WALs verified.')
