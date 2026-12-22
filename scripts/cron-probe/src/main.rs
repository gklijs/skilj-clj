// skilj's next_occurrence_after and latest_occurrence_at_or_before
// (skilj-core/src/event_store/mod.rs), copied as they are there.
use std::io::BufRead;
use std::str::FromStr;

fn next_occurrence_after(schedule: &str, instant: jiff::Timestamp) -> Option<jiff::Timestamp> {
    jiff_cron::Schedule::from_str(schedule).ok()?
        .after(instant.to_zoned(jiff::tz::TimeZone::UTC)).next().map(|o| o.timestamp())
}

fn latest_occurrence_at_or_before(schedule: &str, instant: jiff::Timestamp) -> Option<jiff::Timestamp> {
    let schedule = jiff_cron::Schedule::from_str(schedule).ok()?;
    let utc = |t: jiff::Timestamp| t.to_zoned(jiff::tz::TimeZone::UTC);
    let mut latest = schedule.after(utc(instant)).next_back()?.timestamp();
    while let Some(next) = schedule.after(utc(latest)).next() {
        let next = next.timestamp();
        if next > instant { break; }
        latest = next;
    }
    (latest <= instant).then_some(latest)
}

fn show(t: Option<jiff::Timestamp>) -> String {
    t.map(|t| t.to_string()).unwrap_or_else(|| "none".into())
}

// stdin: expression TAB instant; stdout: expression TAB instant TAB valid TAB next TAB latest
fn main() {
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let (expr, instant) = line.rsplit_once('\t').unwrap();
        let valid = jiff_cron::Schedule::from_str(expr).is_ok();
        let t: jiff::Timestamp = instant.parse().unwrap();
        println!("{}\t{}\t{}\t{}\t{}", expr, instant, valid,
                 show(next_occurrence_after(expr, t)), show(latest_occurrence_at_or_before(expr, t)));
    }
}
