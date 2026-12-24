//! bridge-probe <skilj base url> <unique> <credentials json>
//!
//! Runs the skilj side of skilj's message-broker bridges against one skilj
//! server, step by step, and prints one JSON line per step:
//! `{"step": "<name>", "result": <what it answered>}`. Each step is the
//! bridges' own code: skilj-kafka's, skilj-amqp's and skilj-nats's
//! `dispatch_inbound_message` (the bodies and idempotency keys each sends for
//! a message), and skilj-bridge's batch calls, parked-delivery reports, blob
//! offload and outbound cycle, with a fake broker in place of the real one.
//! The broker half never talks to skilj, so it isn't needed.
//!
//! What a bridge parks is built by a function private to its crate
//! (`inbound_request_body`); the park steps build the same bodies here.
//!
//! The credentials JSON names a credential ("<id>.<secret>") per role:
//! `external` (ExternalEventToken, MoneyDeposited), `external_denied`
//! (ExternalEventToken, MoneyWithdrawn, which doesn't allow external
//! creation), `deposit` and `withdraw` (CommandTokens, DepositMoney and
//! WithdrawMoney), `filed` (ExternalEventToken, DocumentFiled, with the blob
//! fields `doc` and `scan`), `reader`, `reader_p0`, `reader_p1` and
//! `reader_fail` (EventReadTokens, MoneyDeposited) and `reader_filed`
//! (EventReadToken, DocumentFiled).
//!
//! `<unique>` goes into topic, stream, group and key names, so two servers
//! on one database don't take each other's messages for redeliveries.
//! Account ids don't carry it: an outbound partition is chosen from the
//! account, and the two servers' transcripts are compared.

use fe2o3_amqp_types::messaging::MessageId;
use serde_json::{json, Value};
use skilj_bridge::{
    ConsumedEvent, InboundAction, InboundBatcher, InboundBatching, InboundBlobField, InboundBlobs,
    InboundItem, InboundMapping, OutboundRetryState, OutboundSink, OutboundTarget, SkiljError,
};
use skilj_retry::RetryPolicy;
use std::time::Duration;

fn print(step: &str, result: Value) {
    println!("{}", json!({"step": step, "result": result}));
}

/// A refusal from skilj: its status, and its body as JSON when it is JSON.
fn refusal(status: u16, body: &str) -> Value {
    json!({
        "status": status,
        "body": serde_json::from_str::<Value>(body).unwrap_or_else(|_| Value::String(body.to_string())),
    })
}

fn skilj_error(e: &SkiljError) -> Value {
    match e {
        SkiljError::SkiljStatus { status, body } => refusal(status.as_u16(), body),
        other => json!({"error": other.to_string()}),
    }
}

fn kafka_result(result: &Result<(), skilj_kafka::BridgeError>) -> Value {
    match result {
        Ok(()) => json!("ok"),
        Err(skilj_kafka::BridgeError::SkiljStatus { status, body }) => refusal(status.as_u16(), body),
        Err(e) => json!({"error": e.to_string()}),
    }
}

fn amqp_result(result: &Result<(), skilj_amqp::BridgeError>) -> Value {
    match result {
        Ok(()) => json!("ok"),
        Err(skilj_amqp::BridgeError::SkiljStatus { status, body }) => refusal(status.as_u16(), body),
        Err(e) => json!({"error": e.to_string()}),
    }
}

fn nats_result(result: &Result<(), skilj_nats::BridgeError>) -> Value {
    match result {
        Ok(()) => json!("ok"),
        Err(skilj_nats::BridgeError::SkiljStatus { status, body }) => refusal(status.as_u16(), body),
        Err(e) => json!({"error": e.to_string()}),
    }
}

/// The error text a bridge parks a message with.
fn error_text<E: std::fmt::Display>(result: &Result<(), E>) -> String {
    match result {
        Ok(()) => panic!("expected the dispatch to fail"),
        Err(e) => e.to_string(),
    }
}

fn mapping(credential: &str, action: InboundAction) -> InboundMapping {
    InboundMapping {
        credential: credential.to_string(),
        action,
        blobs: None,
    }
}

fn record(credential: &str, event_type: &str) -> InboundMapping {
    mapping(
        credential,
        InboundAction::Record {
            event_type: event_type.to_string(),
        },
    )
}

fn trigger(credential: &str, command_type: &str) -> InboundMapping {
    mapping(
        credential,
        InboundAction::Trigger {
            command_type: command_type.to_string(),
        },
    )
}

fn money(account: &str, amount: i64) -> Value {
    json!({"account_id": account, "amount": amount})
}

/// skilj-kafka's `inbound_request_body` for a `Record` mapping: what it sends,
/// and parks, for the message at `partition_key`/`offset`.
fn kafka_record_body(payload: Value, partition_key: &str, offset: i64) -> Value {
    json!({
        "payload": payload,
        "sourceContent": format!("kafka:{partition_key}:{offset}"),
        "dedupe": {"partitionKey": partition_key, "sequence": offset},
        "correlationId": null,
        "causationId": null,
    })
}

/// skilj-amqp's and skilj-nats's `inbound_request_body` for a `Trigger`
/// mapping, for a message without correlation or causation ids.
fn trigger_body(payload: Value) -> Value {
    json!({"payload": payload, "correlationId": null, "causationId": null})
}

/// skilj-nats's `inbound_request_body` for a `Record` mapping, for a message
/// without correlation or causation ids.
fn nats_record_body(payload: Value) -> Value {
    json!({"payload": payload, "sourceContent": "nats-jetstream", "correlationId": null, "causationId": null})
}

#[allow(clippy::too_many_arguments)]
async fn kafka_send(
    http: &reqwest::Client,
    base: &str,
    mapping: &InboundMapping,
    topic: &str,
    partition: i32,
    offset: i64,
    payload: &[u8],
    ids: (Option<&str>, Option<&str>),
) -> Result<(), skilj_kafka::BridgeError> {
    skilj_kafka::dispatch_inbound_message(
        http, base, mapping, topic, partition, offset, payload, ids.0, ids.1,
    )
    .await
}

/// The error texts later parked, as each bridge would have them.
struct Failures {
    kafka_off_schema: String,
    kafka_not_json: String,
    amqp_off_schema: String,
    nats_off_schema: String,
}

async fn kafka(
    http: &reqwest::Client,
    base: &str,
    u: &str,
    cred: &dyn Fn(&str) -> String,
) -> (String, String) {
    let external = record(&cred("external"), "MoneyDeposited");
    let denied = record(&cred("external_denied"), "MoneyWithdrawn");
    let deposit = trigger(&cred("deposit"), "DepositMoney");
    let withdraw = trigger(&cred("withdraw"), "WithdrawMoney");
    let orders = format!("orders-{u}");
    let commands = format!("commands-{u}");
    let corr = format!("kafka-corr-{u}");
    let cause = format!("kafka-cause-{u}");
    let corr2 = format!("kafka-corr2-{u}");
    let k1 = money("k-1", 5).to_string();
    let r = kafka_send(http, base, &external, &orders, 0, 7, k1.as_bytes(), (Some(&corr), Some(&cause))).await;
    print("kafka: record", kafka_result(&r));
    let r = kafka_send(http, base, &external, &orders, 0, 7, k1.as_bytes(), (Some(&corr), Some(&cause))).await;
    print("kafka: the record redelivered", kafka_result(&r));
    let behind = money("k-1", 6).to_string();
    let r = kafka_send(http, base, &external, &orders, 0, 6, behind.as_bytes(), (None, None)).await;
    print("kafka: a record behind its partition's watermark", kafka_result(&r));
    let other = money("k-2", 7).to_string();
    let r = kafka_send(http, base, &external, &orders, 1, 0, other.as_bytes(), (None, None)).await;
    print("kafka: a record on another partition", kafka_result(&r));
    let off = json!({"account_id": "k-1"}).to_string();
    let off_schema = kafka_send(http, base, &external, &orders, 0, 8, off.as_bytes(), (None, None)).await;
    print("kafka: a record off the schema", kafka_result(&off_schema));
    let not_json = kafka_send(http, base, &external, &orders, 0, 9, b"not json", (None, None)).await;
    print("kafka: a record that isn't JSON", kafka_result(&not_json));
    let r = kafka_send(http, base, &denied, &orders, 0, 1, k1.as_bytes(), (None, None)).await;
    print("kafka: a record of a type without external creation", kafka_result(&r));
    let t = money("k-1", 10).to_string();
    let r = kafka_send(http, base, &deposit, &commands, 0, 3, t.as_bytes(), (Some(&corr2), None)).await;
    print("kafka: trigger", kafka_result(&r));
    let r = kafka_send(http, base, &deposit, &commands, 0, 3, t.as_bytes(), (Some(&corr2), None)).await;
    print("kafka: the trigger redelivered", kafka_result(&r));
    let rejected = money("empty", 1000).to_string();
    let r = kafka_send(http, base, &withdraw, &commands, 0, 4, rejected.as_bytes(), (None, None)).await;
    print("kafka: a trigger decide() rejects", kafka_result(&r));
    let r = kafka_send(http, base, &deposit, &commands, 0, 5, off.as_bytes(), (None, None)).await;
    print("kafka: a trigger off the schema", kafka_result(&r));
    // A key over skilj's 255 characters goes as its hash (wire_idempotency_key).
    let long_topic = format!("{}-{u}", "t".repeat(300));
    let long = money("k-3", 1).to_string();
    let r = kafka_send(http, base, &deposit, &long_topic, 0, 1, long.as_bytes(), (None, None)).await;
    print("kafka: a trigger whose key is too long for skilj", kafka_result(&r));
    let r = kafka_send(http, base, &deposit, &long_topic, 0, 1, long.as_bytes(), (None, None)).await;
    print("kafka: that trigger redelivered", kafka_result(&r));
    (error_text(&off_schema), error_text(&not_json))
}

async fn amqp(
    http: &reqwest::Client,
    base: &str,
    u: &str,
    cred: &dyn Fn(&str) -> String,
) -> String {
    use skilj_amqp::{dispatch_inbound_message as send, InboundMessageMeta as Meta};
    let external = record(&cred("external"), "MoneyDeposited");
    let deposit = trigger(&cred("deposit"), "DepositMoney");
    let grouped = Meta {
        group_id: Some(format!("g-{u}")),
        group_sequence: Some(1),
        message_id: Some(MessageId::String(format!("m-{u}-1"))),
        correlation_id: Some(MessageId::Ulong(42)),
        causation_id: Some(format!("amqp-cause-{u}")),
    };
    let a1 = money("a-1", 3).to_string();
    let r = send(http, base, &external, &grouped, a1.as_bytes()).await;
    print("amqp: record keyed by its group", amqp_result(&r));
    let r = send(http, base, &external, &grouped, a1.as_bytes()).await;
    print("amqp: the record redelivered", amqp_result(&r));
    let by_id = Meta {
        message_id: Some(MessageId::String(format!("m-{u}-2"))),
        ..Meta::default()
    };
    let a2 = money("a-1", 4).to_string();
    let r = send(http, base, &external, &by_id, a2.as_bytes()).await;
    print("amqp: record keyed by its message id", amqp_result(&r));
    let r = send(http, base, &external, &by_id, a2.as_bytes()).await;
    print("amqp: that record redelivered", amqp_result(&r));
    let a3 = money("a-2", 1).to_string();
    let r = send(http, base, &external, &Meta::default(), a3.as_bytes()).await;
    print("amqp: record without ids", amqp_result(&r));
    let keyed = Meta {
        message_id: Some(MessageId::String(format!("t-{u}"))),
        ..Meta::default()
    };
    let a4 = money("a-1", 2).to_string();
    let r = send(http, base, &deposit, &keyed, a4.as_bytes()).await;
    print("amqp: trigger keyed by its message id", amqp_result(&r));
    let r = send(http, base, &deposit, &keyed, a4.as_bytes()).await;
    print("amqp: the trigger redelivered", amqp_result(&r));
    let binary = Meta {
        message_id: Some(MessageId::Binary(format!("bin-{u}").into_bytes().into())),
        correlation_id: Some(MessageId::String(format!("amqp-corr-{u}"))),
        ..Meta::default()
    };
    let a5 = money("a-3", 6).to_string();
    let r = send(http, base, &deposit, &binary, a5.as_bytes()).await;
    print("amqp: trigger with a binary message id", amqp_result(&r));
    let off = Meta {
        message_id: Some(MessageId::String(format!("t2-{u}"))),
        ..Meta::default()
    };
    let off_schema = send(http, base, &deposit, &off, json!({"account_id": "a-1"}).to_string().as_bytes()).await;
    print("amqp: a trigger off the schema", amqp_result(&off_schema));
    error_text(&off_schema)
}

async fn nats(
    http: &reqwest::Client,
    base: &str,
    u: &str,
    cred: &dyn Fn(&str) -> String,
) -> String {
    use skilj_nats::{dispatch_inbound_message as send, InboundMessageMeta as Meta};
    let external = record(&cred("external"), "MoneyDeposited");
    let deposit = trigger(&cred("deposit"), "DepositMoney");
    let meta = |sequence: u64, message_id: Option<String>, ids: (Option<String>, Option<String>)| Meta {
        stream: format!("S-{u}"),
        stream_sequence: sequence,
        message_id,
        correlation_id: ids.0,
        causation_id: ids.1,
    };
    let first = meta(1, None, (Some(format!("nats-corr-{u}")), Some(format!("nats-cause-{u}"))));
    let n1 = money("n-1", 2).to_string();
    let r = send(http, base, &external, &first, n1.as_bytes()).await;
    print("nats: record", nats_result(&r));
    let r = send(http, base, &external, &meta(2, None, (None, None)), money("n-1", 3).to_string().as_bytes()).await;
    print("nats: a later record", nats_result(&r));
    let r = send(http, base, &external, &first, n1.as_bytes()).await;
    print("nats: the first record redelivered after the later one", nats_result(&r));
    let keyed = meta(3, Some(format!("nm-{u}")), (None, None));
    let n4 = money("n-1", 4).to_string();
    let r = send(http, base, &deposit, &keyed, n4.as_bytes()).await;
    print("nats: trigger keyed by its Nats-Msg-Id", nats_result(&r));
    let r = send(http, base, &deposit, &meta(5, Some(format!("nm-{u}")), (None, None)), n4.as_bytes()).await;
    print("nats: the trigger redelivered at a later stream sequence", nats_result(&r));
    let off_schema = send(http, base, &external, &meta(4, None, (None, None)), json!({"amount": 1}).to_string().as_bytes()).await;
    print("nats: a record off the schema", nats_result(&off_schema));
    error_text(&off_schema)
}

/// Sends `bodies` (each with its idempotency key) through
/// `post_inbound_batch`, at most `max_items` a call to begin with.
async fn batch(
    http: &reqwest::Client,
    base: &str,
    mapping: &InboundMapping,
    max_items: usize,
    bodies: &[(Value, Option<String>)],
) -> Value {
    let batcher = InboundBatcher::new(InboundBatching {
        max_items,
        linger: Duration::ZERO,
    });
    let items: Vec<InboundItem<'_>> = bodies
        .iter()
        .map(|(body, key)| InboundItem {
            body,
            idempotency_key: key.as_deref(),
        })
        .collect();
    let done = skilj_bridge::post_inbound_batch(http, base, mapping, &batcher, &items).await;
    json!({"done": done, "of": items.len(), "maxItemsAfter": batcher.max_items()})
}

async fn batches(http: &reqwest::Client, base: &str, u: &str, cred: &dyn Fn(&str) -> String) {
    let external = record(&cred("external"), "MoneyDeposited");
    let deposit = trigger(&cred("deposit"), "DepositMoney");
    let withdraw = trigger(&cred("withdraw"), "WithdrawMoney");
    let partition = format!("batch-{u}:0");
    let records: Vec<(Value, Option<String>)> = (1..=3)
        .map(|i| (kafka_record_body(money("b-1", i), &partition, i), None))
        .collect();
    print("batch: records with Kafka's dedupe cursors", batch(http, base, &external, 10, &records).await);
    print("batch: those records redelivered", batch(http, base, &external, 10, &records).await);
    let keyed: Vec<(Value, Option<String>)> = (1..=3)
        .map(|i| {
            let payload = if i == 2 { json!({"account_id": "b-2"}) } else { money("b-2", i) };
            (nats_record_body(payload), Some(format!("SB-{u}:{i}")))
        })
        .collect();
    print(
        "batch: records with NATS's keys, stopping at one off the schema",
        batch(http, base, &external, 10, &keyed).await,
    );
    let triggers: Vec<(Value, Option<String>)> = (1..=3)
        .map(|i| (trigger_body(money("b-3", i)), Some(format!("bt-{u}:{i}"))))
        .collect();
    print("batch: triggers with keys", batch(http, base, &deposit, 10, &triggers).await);
    print("batch: those triggers redelivered", batch(http, base, &deposit, 10, &triggers).await);
    // skilj takes 100 a call by default: refused as batch_too_large, the
    // bridge halves its batch until skilj takes it.
    let many: Vec<(Value, Option<String>)> = (0..120).map(|_| (trigger_body(money("empty", 1)), None)).collect();
    print(
        "batch: more triggers than skilj takes in one call",
        batch(http, base, &withdraw, 150, &many).await,
    );
}

/// One parked-delivery report, as a bridge sends it after giving up on a
/// message, and what skilj answered.
struct Park<'a> {
    mapping: &'a InboundMapping,
    source: &'a str,
    identifier: String,
    request: Value,
    idempotency_key: Option<String>,
    error: String,
    attempts: u32,
}

async fn park(http: &reqwest::Client, base: &str, park: Park<'_>) -> Value {
    let first_failed_at: jiff::Timestamp = "2026-12-24T10:00:00Z".parse().unwrap();
    let r = skilj_bridge::report_parked_delivery(
        http,
        base,
        park.mapping,
        park.source,
        &park.identifier,
        &park.request,
        park.idempotency_key.as_deref(),
        &park.error,
        park.attempts,
        first_failed_at,
    )
    .await;
    match r {
        Ok(()) => json!("ok"),
        Err(e) => json!({"refusal": skilj_error(&e), "permanent": e.is_permanent_park_refusal()}),
    }
}

async fn parking(
    http: &reqwest::Client,
    base: &str,
    u: &str,
    cred: &dyn Fn(&str) -> String,
    failures: &Failures,
) {
    let external = record(&cred("external"), "MoneyDeposited");
    let denied = record(&cred("external_denied"), "MoneyWithdrawn");
    let deposit = trigger(&cred("deposit"), "DepositMoney");
    let orders = format!("orders-{u}:0");
    let off_schema = || Park {
        mapping: &external,
        source: "kafka-inbound",
        identifier: format!("{orders}:8"),
        request: kafka_record_body(json!({"account_id": "k-1"}), &orders, 8),
        idempotency_key: None,
        error: failures.kafka_off_schema.clone(),
        attempts: 5,
    };
    print("park: kafka's record off the schema", park(http, base, off_schema()).await);
    print("park: the same record again", park(http, base, off_schema()).await);
    let not_json = Park {
        mapping: &external,
        source: "kafka-inbound",
        identifier: format!("{orders}:9"),
        request: kafka_record_body(skilj_bridge::parked_payload(b"not json"), &orders, 9),
        idempotency_key: None,
        error: failures.kafka_not_json.clone(),
        attempts: 1,
    };
    print("park: kafka's record that isn't JSON", park(http, base, not_json).await);
    let amqp = Park {
        mapping: &deposit,
        source: "amqp-inbound",
        identifier: format!("t2-{u}"),
        request: trigger_body(json!({"account_id": "a-1"})),
        idempotency_key: Some(format!("t2-{u}")),
        error: failures.amqp_off_schema.clone(),
        attempts: 3,
    };
    print("park: amqp's trigger off the schema", park(http, base, amqp).await);
    let nats = Park {
        mapping: &external,
        source: "nats-inbound",
        identifier: format!("S-{u}:4"),
        request: nats_record_body(json!({"amount": 1})),
        idempotency_key: Some(format!("S-{u}:4")),
        error: failures.nats_off_schema.clone(),
        attempts: 3,
    };
    print("park: nats's record off the schema", park(http, base, nats).await);
    // wire_idempotency_key turns a key in skilj's own namespace into its hash.
    let reserved = Park {
        mapping: &deposit,
        source: "kafka-inbound",
        identifier: format!("commands-{u}:0:6"),
        request: trigger_body(money("k-1", 1)),
        idempotency_key: Some("skilj-deadline:x".to_string()),
        error: "skilj returned 503 Service Unavailable: ".to_string(),
        attempts: 5,
    };
    print("park: a trigger whose key is in skilj's namespace", park(http, base, reserved).await);
    let refused = Park {
        mapping: &denied,
        source: "kafka-inbound",
        identifier: format!("{orders}:1"),
        request: kafka_record_body(money("k-1", 1), &orders, 1),
        idempotency_key: None,
        error: "e".to_string(),
        attempts: 1,
    };
    print("park: a record of a type without external creation", park(http, base, refused).await);
}

async fn blobs(http: &reqwest::Client, base: &str, u: &str, cred: &dyn Fn(&str) -> String) {
    let field = |name: &str, subject: Option<(&str, &str)>| InboundBlobField {
        field: name.to_string(),
        media_type: "application/pdf".to_string(),
        subject: subject.map(|(key, field)| (key.to_string(), field.to_string())),
    };
    let filed = |fields| InboundMapping {
        credential: cred("filed"),
        action: InboundAction::Record {
            event_type: "DocumentFiled".to_string(),
        },
        blobs: Some(InboundBlobs {
            bounded_context: "banking".to_string(),
            fields,
        }),
    };
    let doc = filed(vec![field("doc", None)]);
    let message = json!({"id": format!("d-{u}"), "doc": "%PDF bridge", "note": "n"}).to_string();
    match skilj_bridge::offload_blob_fields(http, base, &doc, message.as_bytes()).await {
        Ok(Some(payload)) => {
            print("blobs: a document's field uploaded", serde_json::from_slice(&payload).unwrap());
            let r = kafka_send(http, base, &doc, &format!("files-{u}"), 0, 1, &payload, (None, None)).await;
            print("blobs: the document recorded", kafka_result(&r));
        }
        Ok(None) => print("blobs: a document's field uploaded", json!("nothing replaced")),
        Err(e) => print("blobs: a document's field uploaded", skilj_error(&e)),
    }
    let scan = filed(vec![field("scan", Some(("customer", "customer")))]);
    let message = json!({"id": format!("d2-{u}"), "customer": "c1", "scan": "x"}).to_string();
    let r = skilj_bridge::offload_blob_fields(http, base, &scan, message.as_bytes()).await;
    print(
        "blobs: a field for a subject, without a key provider",
        match r {
            Ok(Some(payload)) => serde_json::from_slice(&payload).unwrap(),
            Ok(None) => json!("nothing replaced"),
            Err(e) => skilj_error(&e),
        },
    );
}

#[derive(Debug)]
enum ProbeError {
    Skilj(SkiljError),
    Broker(i64),
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProbeError::Skilj(e) => write!(f, "{e}"),
            ProbeError::Broker(sequence) => write!(f, "broker refused {sequence}"),
        }
    }
}

impl From<SkiljError> for ProbeError {
    fn from(e: SkiljError) -> Self {
        ProbeError::Skilj(e)
    }
}

/// Records what it is handed. With `refuse_second`, refuses every delivery
/// of the second event it sees.
#[derive(Default)]
struct Broker {
    log: Vec<Value>,
    seen: Vec<i64>,
    refuse_second: bool,
}

impl OutboundSink for Broker {
    type Error = ProbeError;

    fn broker_name(&self) -> &'static str {
        "the probe's broker"
    }

    async fn deliver(&mut self, event: &ConsumedEvent) -> Result<(), ProbeError> {
        if !self.seen.contains(&event.sequence) {
            self.seen.push(event.sequence);
        }
        if self.refuse_second && self.seen.get(1) == Some(&event.sequence) {
            self.log.push(json!({"refused": true, "sequence": event.sequence}));
            return Err(ProbeError::Broker(event.sequence));
        }
        self.log.push(json!({
            "sequence": event.sequence,
            "eventType": event.event_type,
            "payload": event.payload,
            "tags": event.tags.iter().map(|t| json!({"key": t.key, "value": t.value})).collect::<Vec<_>>(),
            "correlationId": event.metadata.correlation_id,
            "causationId": event.metadata.causation_id,
        }));
        Ok(())
    }
}

fn target<'a>(credential: &'a str, event_type: &'a str, partition: Option<(u32, u32)>) -> OutboundTarget<'a> {
    OutboundTarget {
        credential,
        event_type,
        partition,
        key_tag_key: Some("account"),
    }
}

async fn cycle(
    http: &reqwest::Client,
    base: &str,
    target: &OutboundTarget<'_>,
    broker: &mut Broker,
    policy: &RetryPolicy,
    state: &mut Option<OutboundRetryState>,
) -> Value {
    match skilj_bridge::outbound_cycle(http, base, target, broker, policy, state).await {
        Ok(served) => json!(served),
        Err(ProbeError::Skilj(e)) => skilj_error(&e),
        Err(e) => json!({"error": e.to_string()}),
    }
}

async fn outbound(http: &reqwest::Client, base: &str, cred: &dyn Fn(&str) -> String) {
    let forever = RetryPolicy::unbounded(Duration::from_secs(1), 2.0, Duration::from_secs(60));
    let reader = cred("reader");
    let mut broker = Broker::default();
    let mut state = None;
    let t = target(&reader, "MoneyDeposited", None);
    let served = cycle(http, base, &t, &mut broker, &forever, &mut state).await;
    print("outbound: a cycle", json!({"served": served, "delivered": broker.log}));
    let last = broker.seen.last().copied().unwrap_or(0);
    let served = cycle(http, base, &t, &mut broker, &forever, &mut state).await;
    print("outbound: caught up", json!({"served": served}));

    let (p0, p1) = (cred("reader_p0"), cred("reader_p1"));
    let mut halves = Vec::new();
    for (credential, index) in [(&p0, 0), (&p1, 1)] {
        let mut broker = Broker::default();
        let mut state = None;
        let served = cycle(http, base, &target(credential, "MoneyDeposited", Some((index, 2))), &mut broker, &forever, &mut state).await;
        halves.push(json!({"served": served, "delivered": broker.log}));
    }
    print("outbound: two partitions", json!(halves));

    // Retried at once, given up after the second failure.
    let twice = RetryPolicy::bounded(Duration::ZERO, 1.0, Duration::ZERO, 2);
    let failing = cred("reader_fail");
    let t = target(&failing, "MoneyDeposited", None);
    let mut broker = Broker {
        refuse_second: true,
        ..Broker::default()
    };
    let mut state = None;
    let mut served = Vec::new();
    for _ in 0..3 {
        served.push(cycle(http, base, &t, &mut broker, &twice, &mut state).await);
    }
    print(
        "outbound: a broker refusing the second event",
        json!({"served": served, "log": broker.log}),
    );

    let filed = cred("reader_filed");
    let mut state = None;
    let served = cycle(http, base, &target(&filed, "MoneyDeposited", None), &mut Broker::default(), &forever, &mut state).await;
    print("outbound: a token for another event type", served);
    let mut state = None;
    let served = cycle(http, base, &target("abc.def", "MoneyDeposited", None), &mut Broker::default(), &forever, &mut state).await;
    print("outbound: an unknown token", served);

    let r = skilj_bridge::ack(http, base, &reader, last, Some("other-epoch")).await;
    print(
        "outbound: an acknowledgement in another epoch",
        match r {
            Ok(()) => json!("ok"),
            Err(e) => json!({"refusal": skilj_error(&e), "epochChanged": e.is_epoch_changed()}),
        },
    );
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let [_, base, u, credentials] = args.as_slice() else {
        eprintln!("usage: bridge-probe <skilj base url> <unique> <credentials json>");
        std::process::exit(2);
    };
    let credentials: Value = serde_json::from_str(credentials).expect("the credentials are JSON");
    let cred = |name: &str| -> String {
        credentials[name]
            .as_str()
            .unwrap_or_else(|| panic!("no {name} credential"))
            .to_string()
    };
    let http = skilj_bridge::http_client();
    let (kafka_off_schema, kafka_not_json) = kafka(&http, base, u, &cred).await;
    let amqp_off_schema = amqp(&http, base, u, &cred).await;
    let nats_off_schema = nats(&http, base, u, &cred).await;
    batches(&http, base, u, &cred).await;
    let failures = Failures {
        kafka_off_schema,
        kafka_not_json,
        amqp_off_schema,
        nats_off_schema,
    };
    parking(&http, base, u, &cred, &failures).await;
    blobs(&http, base, u, &cred).await;
    outbound(&http, base, &cred).await;
}
