use protocol_mysql::{effects::extract_effects, prepared_enforce::{decide_prepare,decide_execute,create_entry_from_prepare}, prepared_registry::PreparedRegistry,session::MySqlSessionState};
fn main() {
 let mut session=MySqlSessionState::default(); session.active_database=Some("testdb".into());
 for sql in ["UPDATE t SET x=? WHERE id=?","INSERT INTO t VALUES (?, ?)","UPDATE t SET x=1 WHERE id=2","INSERT INTO t VALUES (1, 2)","SELECT ?","SELECT * FROM ?"] {
  println!("SQL={sql}\nEFFECTS={:#?}",extract_effects(sql,"testdb"));
  let mut payload=vec![0x16];payload.extend_from_slice(sql.as_bytes());
  println!("PREPARE={:#?}",decide_prepare(&payload,&session,"testdb"));
 }
 for sql in ["SELECT ?", "UPDATE t SET x=? WHERE id=?", "INSERT INTO t VALUES (?, ?)"] {
  for scenario in ["same", "db_drift", "charset_drift", "long_data"] {
   let mut reg=PreparedRegistry::new(8);
   let count=if sql=="SELECT ?" {1} else {2};
   let mut entry=create_entry_from_prepare(7,sql.into(),count,&session);
   if scenario=="long_data" {entry.long_data.insert(0,vec![b'x']);}
   reg.insert(entry).unwrap();
   let mut current=session.clone();
   if scenario=="db_drift" {current.active_database=Some("otherdb".into());}
   if scenario=="charset_drift" {current.charset_client=8;}
   let mut payload=vec![0x17];payload.extend_from_slice(&7u32.to_le_bytes());payload.push(0);payload.extend_from_slice(&1u32.to_le_bytes());
   payload.extend_from_slice(&[0,1]);
   for _ in 0..count {payload.extend_from_slice(&[3,0]);}
   for n in 0..count {payload.extend_from_slice(&(n as i32+1).to_le_bytes());}
   println!("EXECUTE sql={sql} scenario={scenario} payload={payload:02x?}\n{:#?}",decide_execute(&payload,&reg,&current,"testdb"));
  }
 }
}
