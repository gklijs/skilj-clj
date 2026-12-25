//! tools-probe <part> <arguments>
//!
//! Runs skilj's own Rust tools that need no port against one skilj
//! deployment, and prints one JSON line per step: `{"step": "<name>",
//! "result": <what the tool showed>}`. Each step is the tool's own code:
//!
//! - `tui <graphql url> <role jwt> <bounded context> [graphql prefix]`:
//!   skilj-tui's `App`, fed keys as its terminal would feed them, with its
//!   live events subscription started as its `main` starts it, drawn by its
//!   own `ui` on a test terminal after each step. Blobs it downloads land in
//!   the current directory, as they do for skilj-tui. With a prefix, it talks
//!   to a federation subgraph, as `skilj-tui --graphql-prefix` does.
//! - `inspector <database url>`: skilj-inspector's data layer, each bounded
//!   context loaded and shown as `skilj_core` decodes it, then its console's
//!   `App`, fed keys and drawn after each step.
//! - `inspector-mcp <skilj-inspector binary> <database url>`: the lines
//!   `skilj-inspector mcp` writes back to the same requests.
//! - `temporal-poll <skilj base url> <temporal address> <bounded context> <mappings json>`:
//!   skilj-temporal's `poll_once`, once per mapping, with what it returned.
//! - `temporal-run <skilj base url> <temporal address> <bounded context> <mappings json> <millis>`:
//!   skilj-temporal's `run_until`, stopped after that many milliseconds.
//! - `temporal-dump <temporal address> <workflow ids json>`: each workflow
//!   execution as Temporal describes it, with the history the bridge left.
//!
//! A mapping is `{"eventType", "credential", "tagKey"}` with either
//! `"signal": <signal name>` or `"start": {"workflowType", "taskQueue"}`.

use crossterm::event::{Event as TermEvent, KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

fn print(step: &str, result: Value) {
    println!("{}", json!({"step": step, "result": result}));
}

const WIDTH: u16 = 160;
const HEIGHT: u16 = 60;

fn test_terminal() -> Terminal<TestBackend> {
    Terminal::new(TestBackend::new(WIDTH, HEIGHT)).expect("a test terminal")
}

/// The terminal's screen, line by line, without trailing blanks.
fn screen(terminal: &Terminal<TestBackend>) -> Value {
    let buffer = terminal.backend().buffer();
    let area = buffer.area;
    let lines = (0..area.height).map(|y| {
        let line: String = (0..area.width).map(|x| buffer[(x, y)].symbol()).collect();
        Value::String(line.trim_end().to_string())
    });
    Value::Array(lines.collect())
}

/// `{:#?}` output, line by line.
fn debug_lines(value: &impl std::fmt::Debug) -> Value {
    Value::Array(
        format!("{value:#?}")
            .lines()
            .map(|line| Value::String(line.to_string()))
            .collect(),
    )
}

fn key(code: KeyCode) -> TermEvent {
    TermEvent::Key(KeyEvent::new(code, KeyModifiers::NONE))
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| args.get(i).map(String::as_str).expect("missing argument");
    match args.first().map(String::as_str) {
        Some("tui") => tui::run(arg(1), arg(2), arg(3), args.get(4).map_or("", String::as_str)).await,
        Some("inspector") => inspector::console(arg(1)).await,
        Some("inspector-mcp") => inspector::mcp(arg(1), arg(2)).await,
        Some("temporal-poll") => temporal::poll(arg(1), arg(2), arg(3), arg(4)).await,
        Some("temporal-run") => {
            temporal::run(arg(1), arg(2), arg(3), arg(4), arg(5).parse().expect("millis")).await
        }
        Some("temporal-dump") => temporal::dump(arg(1), arg(2)).await,
        _ => {
            eprintln!("usage: see scripts/tools-probe/src/main.rs");
            std::process::exit(2);
        }
    }
}

mod tui {
    use super::*;
    use skilj_tui::app::{App, AppEvent, CommandsStage};
    use skilj_tui::graphql::{self, Client, TokenSource};

    struct Session {
        app: App,
        rx: mpsc::UnboundedReceiver<AppEvent>,
        terminal: Terminal<TestBackend>,
    }

    /// Whether the app still waits for an answer it asked for.
    fn busy(app: &App) -> bool {
        let commands = match &app.commands.stage {
            CommandsStage::Picking { loading, .. } | CommandsStage::Form { loading, .. } => *loading,
        };
        app.query_events.types_loading
            || app.query_events.query_loading
            || commands
            || app.projections.loading
            || app.parked_deliveries.loading
            || app.parked_deliveries.action_pending.is_some()
            || app
                .status
                .as_deref()
                .is_some_and(|status| status.starts_with("downloading "))
    }

    impl Session {
        /// Hands the app what arrives until it waits for nothing and half a
        /// second has passed without anything arriving.
        async fn settle(&mut self) {
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                match tokio::time::timeout(Duration::from_millis(500), self.rx.recv()).await {
                    Ok(Some(event)) => self.app.handle(event),
                    Ok(None) => return,
                    Err(_) if busy(&self.app) && Instant::now() < deadline => {}
                    Err(_) => return,
                }
            }
        }

        async fn press(&mut self, code: KeyCode) {
            self.app.handle(AppEvent::Term(key(code)));
            self.settle().await;
        }

        async fn type_text(&mut self, text: &str) {
            for c in text.chars() {
                self.app.handle(AppEvent::Term(key(KeyCode::Char(c))));
            }
            self.settle().await;
        }

        async fn erase(&mut self, count: usize) {
            for _ in 0..count {
                self.app.handle(AppEvent::Term(key(KeyCode::Backspace)));
            }
            self.settle().await;
        }

        /// From the command type picker, opens the form of `name`.
        async fn pick_command(&mut self, name: &str) {
            let index = match &self.app.commands.stage {
                CommandsStage::Picking { types, .. } => types.iter().position(|t| t.name == name),
                CommandsStage::Form { .. } => None,
            };
            let Some(index) = index else {
                print(&format!("commands: no {name} to pick"), Value::Null);
                return;
            };
            for _ in 0..8 {
                self.app.handle(AppEvent::Term(key(KeyCode::Up)));
            }
            for _ in 0..index {
                self.app.handle(AppEvent::Term(key(KeyCode::Down)));
            }
            self.press(KeyCode::Enter).await;
        }

        fn show(&mut self, step: &str) {
            let app = &self.app;
            self.terminal
                .draw(|frame| skilj_tui::ui::draw(frame, app))
                .expect("drawing the app");
            print(step, screen(&self.terminal));
        }
    }

    /// What the blob downloads saved in the current directory: each file's
    /// contents, sorted (their names are blob ids, which differ per run).
    fn saved_blobs() -> Value {
        let mut contents: Vec<String> = std::fs::read_dir(".")
            .expect("the current directory")
            .filter_map(Result::ok)
            .filter(|entry| entry.path().is_file())
            .map(|entry| String::from_utf8_lossy(&std::fs::read(entry.path()).unwrap()).into_owned())
            .collect();
        contents.sort();
        json!(contents)
    }

    pub async fn run(endpoint: &str, jwt: &str, bounded_context: &str, prefix: &str) {
        let url: reqwest::Url = endpoint.parse().expect("the GraphQL url");
        let token = TokenSource::fixed(jwt.to_string());
        let client =
            Arc::new(Client::with_token_source(url.clone(), token.clone()).with_prefix(prefix));
        let (tx, rx) = mpsc::unbounded_channel();
        // As skilj-tui's main starts it.
        let mut live = graphql::spawn_live_events(
            graphql::to_websocket_url(&url),
            token,
            prefix.to_string(),
            bounded_context.to_string(),
            Duration::from_millis(500),
            Duration::from_secs(30),
        );
        let live_tx = tx.clone();
        tokio::spawn(async move {
            while let Some(result) = live.recv().await {
                if live_tx.send(AppEvent::LiveEvent(result)).is_err() {
                    return;
                }
            }
        });
        let app = App::new(client, bounded_context.to_string(), tx);
        let mut s = Session {
            app,
            rx,
            terminal: test_terminal(),
        };
        // The subscription is up before anything is written.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        s.settle().await;
        s.show("live events, at start");

        s.press(KeyCode::Char('2')).await;
        s.show("query events: the event types");
        let types = s.app.query_events.types.len();
        for i in 0..types {
            s.press(KeyCode::Char(' ')).await;
            if i + 1 < types {
                s.press(KeyCode::Down).await;
            }
        }
        s.show("query events: every type checked");
        s.press(KeyCode::Enter).await;
        s.show("query events: the first page");
        s.press(KeyCode::Char('s')).await;
        s.show("query events: retracted or in doubt");
        s.press(KeyCode::Char('n')).await;
        s.show("query events: the next page");
        s.press(KeyCode::Char('b')).await;
        s.show("query events: the blobs downloaded");
        print("query events: the blobs saved", saved_blobs());

        s.press(KeyCode::Char('3')).await;
        s.show("commands: the command types");
        s.pick_command("DepositMoney").await;
        s.show("commands: DepositMoney's form");
        s.type_text("acc-3").await;
        s.press(KeyCode::Tab).await;
        s.type_text("25").await;
        s.show("commands: DepositMoney filled in");
        s.press(KeyCode::Enter).await;
        s.show("commands: DepositMoney submitted");
        s.press(KeyCode::Esc).await;
        s.pick_command("WithdrawMoney").await;
        s.type_text("acc-3").await;
        s.press(KeyCode::Tab).await;
        s.type_text("1000").await;
        s.press(KeyCode::Enter).await;
        s.show("commands: WithdrawMoney refused");
        s.press(KeyCode::Esc).await;
        s.pick_command("DepositMoney").await;
        s.press(KeyCode::Enter).await;
        s.show("commands: DepositMoney with nothing filled in");
        s.press(KeyCode::Esc).await;
        s.pick_command("WithdrawMoneyFast").await;
        s.type_text("acc-1").await;
        s.press(KeyCode::Tab).await;
        s.type_text("5").await;
        s.press(KeyCode::Enter).await;
        s.show("commands: WithdrawMoneyFast submitted");
        s.press(KeyCode::Esc).await;

        s.press(KeyCode::Char('4')).await;
        s.type_text("AccountBalance").await;
        s.press(KeyCode::Tab).await;
        s.type_text("acc-1").await;
        s.press(KeyCode::Enter).await;
        s.show("projections: AccountBalance of acc-1");
        s.press(KeyCode::Tab).await;
        s.type_text("3").await;
        s.press(KeyCode::Enter).await;
        s.show("projections: AccountBalance of acc-1, at sequence 3");
        s.press(KeyCode::Tab).await;
        s.erase("AccountBalance".len()).await;
        s.type_text("Nope").await;
        s.press(KeyCode::Enter).await;
        s.show("projections: a projection that doesn't exist");
        s.press(KeyCode::Esc).await;

        // Newest first: the external event, the trigger, the route.
        s.press(KeyCode::Char('5')).await;
        s.show("parked deliveries: the list");
        s.press(KeyCode::Enter).await;
        s.show("parked deliveries: the external event retried");
        s.press(KeyCode::Enter).await;
        s.show("parked deliveries: the trigger retried, failing again");
        s.press(KeyCode::Down).await;
        s.press(KeyCode::Enter).await;
        s.show("parked deliveries: the route retried");
        s.press(KeyCode::Char('r')).await;
        s.show("parked deliveries: refreshed");
        s.press(KeyCode::Char('d')).await;
        s.show("parked deliveries: the trigger discarded");
        s.press(KeyCode::Char('r')).await;
        s.show("parked deliveries: refreshed again");
        s.press(KeyCode::Esc).await;

        // What the commands and the retry wrote, as it arrived.
        tokio::time::sleep(Duration::from_millis(1000)).await;
        s.settle().await;
        s.show("live events, after the commands");
        s.press(KeyCode::Char('/')).await;
        s.type_text("acc-3").await;
        s.press(KeyCode::Enter).await;
        s.show("live events, filtered on acc-3");
    }
}

mod inspector {
    use super::*;
    use crossterm::event::KeyCode;
    use skilj_inspector::app::App;
    use skilj_inspector::data;
    use std::collections::BTreeMap;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
    use tokio::process::{ChildStdin, ChildStdout};

    pub async fn console(database_url: &str) {
        let pool = skilj_core::db::connect(database_url)
            .await
            .expect("connecting to the database");
        let contexts = data::load_bounded_contexts(&pool)
            .await
            .expect("the bounded contexts");
        print("data: the bounded contexts", debug_lines(&contexts));
        for context in &contexts {
            match data::load_bounded_context_data(&pool, &context.name).await {
                Ok(loaded) => {
                    let stances: BTreeMap<_, _> = loaded.event_stances.iter().collect();
                    print(
                        &format!("data: {}", context.name),
                        json!({
                            "event_types": debug_lines(&loaded.event_types),
                            "command_types": debug_lines(&loaded.command_types),
                            "projections": debug_lines(&loaded.projections),
                            "recent_events": debug_lines(&loaded.recent_events),
                            "event_stances": debug_lines(&stances),
                        }),
                    );
                }
                Err(err) => print(
                    &format!("data: {}", context.name),
                    json!({"error": err.to_string()}),
                ),
            }
        }

        let mut app = App::new(pool, contexts.clone());
        let mut terminal = test_terminal();
        let mut show = |app: &App, step: &str| {
            terminal
                .draw(|frame| skilj_inspector::ui::draw(frame, app))
                .expect("drawing the console");
            print(step, screen(&terminal));
        };
        show(&app, "console: at start");
        app.handle_key(KeyCode::Char('2')).await;
        show(&app, "console: a tab before a bounded context is chosen");
        for (i, context) in contexts.iter().enumerate() {
            app.handle_key(KeyCode::Char('1')).await;
            for _ in 0..contexts.len() {
                app.handle_key(KeyCode::Up).await;
            }
            for _ in 0..i {
                app.handle_key(KeyCode::Down).await;
            }
            app.handle_key(KeyCode::Enter).await;
            show(&app, &format!("console: {}, event types", context.name));
            for (tab, name) in [('3', "command types"), ('4', "projections"), ('5', "events")] {
                app.handle_key(KeyCode::Char(tab)).await;
                show(&app, &format!("console: {}, {name}", context.name));
            }
            app.handle_key(KeyCode::Down).await;
            app.handle_key(KeyCode::Char('r')).await;
            show(&app, &format!("console: {}, events refreshed", context.name));
        }
        app.handle_key(KeyCode::Char('1')).await;
        app.handle_key(KeyCode::Char('r')).await;
        show(&app, "console: bounded contexts refreshed");
    }

    struct McpClient {
        stdin: ChildStdin,
        lines: Lines<BufReader<ChildStdout>>,
        id: i64,
    }

    impl McpClient {
        async fn send(&mut self, message: Value) {
            let mut line = message.to_string();
            line.push('\n');
            self.stdin.write_all(line.as_bytes()).await.expect("writing to the server");
            self.stdin.flush().await.expect("flushing to the server");
        }

        async fn request(&mut self, method: &str, params: Value) -> Value {
            self.id += 1;
            self.send(json!({"jsonrpc": "2.0", "id": self.id, "method": method, "params": params}))
                .await;
            match tokio::time::timeout(Duration::from_secs(30), self.lines.next_line()).await {
                Ok(Ok(Some(line))) => {
                    serde_json::from_str(&line).unwrap_or(Value::String(line))
                }
                other => json!({"no answer": format!("{other:?}")}),
            }
        }
    }

    pub async fn mcp(binary: &str, database_url: &str) {
        let mut child = tokio::process::Command::new(binary)
            .arg("mcp")
            .env("DATABASE_URL", database_url)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("starting skilj-inspector mcp");
        let mut client = McpClient {
            stdin: child.stdin.take().unwrap(),
            lines: BufReader::new(child.stdout.take().unwrap()).lines(),
            id: 0,
        };
        let initialized = client
            .request(
                "initialize",
                json!({"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "tools-probe", "version": "0"}}),
            )
            .await;
        print("mcp: initialize", initialized);
        client
            .send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .await;
        print("mcp: tools/list", client.request("tools/list", json!({})).await);
        let calls = [
            ("list_bounded_contexts", json!({})),
            ("describe_bounded_context", json!({"bounded_context": "banking"})),
            ("describe_bounded_context", json!({"bounded_context": "courses"})),
            ("describe_bounded_context", json!({"bounded_context": "nope"})),
            ("read_events", json!({"bounded_context": "banking"})),
            ("read_events", json!({"bounded_context": "banking", "event_types": ["MoneyDeposited"], "limit": 2})),
            ("read_events", json!({"bounded_context": "banking", "tags": [{"key": "account", "value": "acc-1"}]})),
            ("read_events", json!({"bounded_context": "banking", "event_types": ["DocumentFiled"]})),
            ("read_events", json!({"bounded_context": "courses"})),
            ("command_history", json!({"bounded_context": "banking", "command_type": "DepositMoney",
                                        "payload": {"account_id": "acc-1", "amount": 5}})),
            ("command_history", json!({"bounded_context": "banking", "command_type": "WithdrawMoneyFast",
                                        "payload": {"account_id": "acc-2", "amount": 1}, "limit": 1})),
            ("command_history", json!({"bounded_context": "courses", "command_type": "EnrollStudentInCourse",
                                        "payload": {"student_id": "s1", "course_id": "c1"}})),
            ("command_history", json!({"bounded_context": "banking", "command_type": "DepositMoney",
                                        "payload": {"account_id": 5}})),
        ];
        for (name, arguments) in calls {
            let step = format!("mcp: {name} {arguments}");
            let answer = client
                .request("tools/call", json!({"name": name, "arguments": arguments}))
                .await;
            print(&step, answer);
        }
        drop(client);
        let _ = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
    }
}

mod temporal {
    use super::*;
    use base64::Engine;
    use skilj_temporal::{EventTypeMapping, MappingAction};
    use temporalio_client::{Client, ClientOptions, Connection, ConnectionOptions};
    use temporalio_common::UntypedWorkflow;

    async fn connect(address: &str) -> Client {
        let connection = Connection::connect(
            ConnectionOptions::new(address.parse::<temporalio_client::Url>().expect("an address"))
                .keep_alive(None)
                .build(),
        )
        .await
        .expect("connecting to Temporal");
        Client::new(connection, ClientOptions::new("default").build()).expect("a Temporal client")
    }

    fn mappings(json: &str) -> Vec<EventTypeMapping> {
        let mappings: Vec<Value> = serde_json::from_str(json).expect("the mappings");
        let text = |m: &Value, k: &str| m[k].as_str().expect(k).to_string();
        mappings
            .iter()
            .map(|m| EventTypeMapping {
                event_type: text(m, "eventType"),
                credential: text(m, "credential"),
                correlation_tag_key: text(m, "tagKey"),
                action: match m.get("signal") {
                    Some(signal) => MappingAction::Signal {
                        signal_name: signal.as_str().expect("signal").to_string(),
                    },
                    None => MappingAction::Start {
                        workflow_type: text(&m["start"], "workflowType"),
                        task_queue: text(&m["start"], "taskQueue"),
                    },
                },
            })
            .collect()
    }

    pub async fn poll(base: &str, address: &str, bounded_context: &str, json: &str) {
        let client = connect(address).await;
        let http = skilj_temporal::http_client();
        for mapping in mappings(json) {
            let result =
                skilj_temporal::poll_once(&http, base, &client, bounded_context, &mapping).await;
            let result = match result {
                Ok(served) => json!({"served": served}),
                Err(e) => json!({"error": e.to_string()}),
            };
            print(&format!("temporal: poll_once {}", mapping.event_type), result);
        }
    }

    pub async fn run(base: &str, address: &str, bounded_context: &str, json: &str, millis: u64) {
        let client = connect(address).await;
        let mappings = mappings(json);
        skilj_temporal::run_until(
            base,
            &client,
            bounded_context,
            &mappings,
            Duration::from_millis(100),
            tokio::time::sleep(Duration::from_millis(millis)),
        )
        .await;
        print("temporal: run_until", json!({"stopped after ms": millis}));
    }

    /// Every payload in `value` decoded: each `{"metadata", "data"}` with
    /// JSON data becomes that JSON.
    fn decode_payloads(value: &Value) -> Value {
        match value {
            Value::Object(map) => {
                if let Some(Value::String(data)) = map.get("data") {
                    if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(data) {
                        if let Ok(decoded) = serde_json::from_slice::<Value>(&bytes) {
                            return json!({"decoded": decoded});
                        }
                    }
                }
                Value::Object(
                    map.iter()
                        .map(|(k, v)| (k.clone(), decode_payloads(v)))
                        .collect(),
                )
            }
            Value::Array(items) => Value::Array(items.iter().map(decode_payloads).collect()),
            other => other.clone(),
        }
    }

    /// A history event: its kind, and what the bridge decided of it - the
    /// workflow type, task queue, signal name and input, when it has them.
    fn summary(event: &Value) -> Value {
        let Some((kind, attributes)) = event
            .get("attributes")
            .and_then(Value::as_object)
            .and_then(|a| a.iter().next())
        else {
            return json!({"kind": null});
        };
        let mut summary = serde_json::Map::new();
        summary.insert("kind".into(), json!(kind));
        for field in ["workflow_type", "task_queue", "signal_name", "input"] {
            if let Some(value) = attributes.get(field).filter(|v| !v.is_null()) {
                summary.insert(field.into(), decode_payloads(value));
            }
        }
        Value::Object(summary)
    }

    pub async fn dump(address: &str, ids: &str) {
        let client = connect(address).await;
        let ids: Vec<String> = serde_json::from_str(ids).expect("the workflow ids");
        for id in ids {
            let handle = client.get_workflow_handle::<UntypedWorkflow>(id.clone());
            let step = format!("temporal: workflow {id}");
            match handle.describe(Default::default()).await {
                Err(e) => print(&step, json!({"error": e.to_string()})),
                Ok(description) => {
                    let history = handle
                        .fetch_history(Default::default())
                        .to_json()
                        .await
                        .expect("the workflow's history");
                    let history: Value = serde_json::from_slice(&history).expect("history JSON");
                    print(
                        &step,
                        json!({
                            "workflowType": description.workflow_type(),
                            "taskQueue": description.task_queue(),
                            "status": format!("{:?}", description.status()),
                            "history": history["events"].as_array().map(|events| {
                                events.iter().map(summary).collect::<Vec<_>>()
                            }),
                        }),
                    );
                }
            }
        }
    }
}
