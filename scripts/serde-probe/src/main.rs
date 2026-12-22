use std::io::BufRead;
fn main() {
    // one JSON number literal per line -> what skilj's json_scalar_to_string gives
    // for {"n": <literal>} parsed as serde_json::Value, and how serde_json writes it back
    for line in std::io::stdin().lock().lines() {
        let lit = line.unwrap();
        let v: serde_json::Value = match serde_json::from_str(&format!("{{\"n\":{lit}}}")) {
            Ok(v) => v, Err(e) => { println!("{lit}\tERR {e}\tERR"); continue; }
        };
        let n = &v["n"];
        println!("{lit}\t{}\t{}", n.to_string(), serde_json::to_string(&v).unwrap());
    }
}
