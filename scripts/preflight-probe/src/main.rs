//! `preflight-probe <database url> [exact] [text]`: skilj's upgrade preflight
//! of the database on stdout, the `PreflightReport` skilj's own
//! `preflight::inspect` returns - as pretty JSON, or with `text` as the report
//! displays itself - with exact row counts when `exact` is given.

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let url = args.next().expect("usage: preflight-probe <database url> [exact] [text]");
    let rest: Vec<String> = args.collect();
    let exact = rest.iter().any(|a| a == "exact");
    let text = rest.iter().any(|a| a == "text");
    let pool = skilj_core::db::connect_read_only(&url, skilj_core::db::PgPoolOptions::new(), None)
        .await
        .expect("connecting read-only");
    let options = skilj_core::preflight::InspectOptions::new().exact_counts(exact);
    let report = skilj_core::preflight::inspect(&pool, &options)
        .await
        .expect("inspecting");
    if text {
        print!("{report}");
    } else {
        println!("{}", serde_json::to_string_pretty(&report).expect("serializing"));
    }
}
