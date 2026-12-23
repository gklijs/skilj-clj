use std::io::BufRead;

fn main() {
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        match line.parse::<jiff::Timestamp>() {
            Ok(t) => println!("ok {}", t.as_nanosecond()),
            Err(e) => println!("err {e}"),
        }
    }
}
