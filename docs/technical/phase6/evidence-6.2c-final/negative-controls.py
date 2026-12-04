"""Run from repository root. Each mutation is temporary and restored byte-for-byte."""
from pathlib import Path
import difflib, hashlib, json, os, subprocess
OUT=Path(__file__).resolve().parent
ROOT=OUT.parents[3]
ENV=os.environ.copy();ENV['PATH']='/tmp/axis-phase6-2b-python/bin:'+ENV['PATH']
check=['cargo','check','--workspace']
def replace_once(text,old,new):
    assert text.count(old)==1,(old,text.count(old))
    return text.replace(old,new,1)
def no_classification(text):
    a=text.index('pub(crate) fn classify('); b=text.index('pub(crate) fn denied(',a)
    chunk=text[a:b];assert chunk.count(' | Ping')==1
    return text[:a]+chunk.replace(' | Ping','',1)+text[b:]
def no_clean_guard(text):
    a=text.index('    pub fn commit_event(');b=text.index('    fn commit_internal(',a)
    chunk=text[a:b];assert chunk.count('                | AuditEventType::RunClosedClean')==1
    return text[:a]+chunk.replace('                | AuditEventType::RunClosedClean','',1)+text[b:]
def no_receipt(text):
    a=text.index('let minted = mint_approved(');b=text.index('if minted.is_ok()',a)
    chunk=text[a:b];assert chunk.count('                                        receipt,')==1
    return text[:a]+chunk.replace('                                        receipt,','                                        (),',1)+text[b:]
CASES=[
 ('a-command-without-permit','crates/protocol-mysql/src/tap.rs',lambda s:replace_once(s,'let result = upstream_writer.send_permitted(permit).await;','let result = upstream_writer.send_permitted(Vec::new()).await;'),check,'E0308'),
 ('b-unclassified-command','crates/protocol-mysql/src/execution_gate.rs',no_classification,check,'E0004'),
 ('c-decoder-raw-relay','crates/protocol-mysql/src/tap.rs',lambda s:replace_once(s,'warn!(error=%e, "client frame decode error");','warn!(error=%e, "client frame decode error");\n                let _ = upstream_writer.send_permitted(buf.clone()).await;'),check,'E0308'),
 ('d-clean-close-without-ack','crates/axis-audit/src/logger.rs',no_clean_guard,['cargo','test','-p','protocol-mysql','--test','run_boundaries','concrete_flush_ack_is_required','--','--nocapture'],'logger.commit_event(forged).is_err()'),
 ('e-approved-mint-without-receipt','crates/protocol-mysql/src/tap.rs',no_receipt,check,'E0308'),
 ('f-socket-method-lint','crates/protocol-mysql/src/lib.rs',lambda s:s+'\n#[allow(dead_code)]\nfn negative_socket_write(stream: &tokio::net::TcpStream) { let _ = stream.try_write(b"raw command"); }\n',['cargo','clippy','--workspace','--','-D','warnings'],'disallowed_methods'),
 ('g-socket-type-lint','crates/protocol-mysql/src/lib.rs',lambda s:s+'\n#[allow(dead_code)]\nfn negative_socket_type(_: std::net::TcpStream) {}\n',['cargo','clippy','--workspace','--','-D','warnings'],'disallowed_types'),
]
statuses={}
for label,filename,mutate,command,diagnostic in CASES:
    path=ROOT/filename;original=path.read_bytes();changed=mutate(original.decode()).encode()
    assert changed!=original
    (OUT/f'negative-{label}.patch.txt').write_text(''.join(difflib.unified_diff(original.decode().splitlines(True),changed.decode().splitlines(True),fromfile=filename,tofile=filename)))
    try:
        path.write_bytes(changed)
        with (OUT/f'negative-{label}.txt').open('w') as log:
            log.write('$ '+' '.join(command)+'\n');log.flush()
            result=subprocess.run(command,cwd=ROOT,env=ENV,stdout=log,stderr=subprocess.STDOUT)
    finally:
        path.write_bytes(original)
        assert path.read_bytes()==original
    raw=(OUT/f'negative-{label}.txt').read_text()
    statuses[label]={'exit':result.returncode,'expected_diagnostic':diagnostic,'diagnostic_found':diagnostic in raw,'source_restored':True,'restored_sha256':hashlib.sha256(original).hexdigest()}
    (OUT/'negative-status.json').write_text(json.dumps(statuses,indent=2)+'\n')
    print(label,result.returncode,diagnostic in raw,flush=True)
    assert result.returncode!=0 and diagnostic in raw,label
