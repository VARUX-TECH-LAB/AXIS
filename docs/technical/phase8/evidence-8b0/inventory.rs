use serde_json::{json,Value};
fn main() {
 let cases:Vec<Value>=serde_json::from_slice(&std::fs::read(std::env::args().nth(1).unwrap()).unwrap()).unwrap();
 for case in cases {
  match pg_query::parse(case["sql"].as_str().unwrap()) {
   Ok(parsed)=>{
    let ast=serde_json::to_value(parsed.protobuf).unwrap();let mut pending=vec![&ast];
    while let Some(value)=pending.pop() {
     match value {
      Value::Object(fields)=>{if let Some(call)=fields.get("FuncCall") {println!("INVENTORY {}",json!({"source":case["source"],"call":call["funcname"]}));}pending.extend(fields.values());},
      Value::Array(items)=>pending.extend(items), _=>{}
     }
    }
   },
   Err(e)=>println!("PARSE_ERROR {}",json!({"source":case["source"],"error":e.to_string()}))
  }
 }
}
