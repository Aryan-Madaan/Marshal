//! What the conformance cases don't reach.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use common::{stub, Servers, Step};
use marshal_client::*;
use serde_json::{json, Value};

const ALLOW: &str = r#"{"decision":"allow","reason":"ok","result":1,"model":"m"}"#;

fn client(url: &str) -> Client {
    Client::new(Options::new(url, "made-up-test-token")).unwrap()
}

type Done = Result<i32, std::io::Error>;

#[test]
fn a_failed_report_neither_hides_nor_repeats_the_call() {
    let (url, _) = stub(|path, _| match path {
        "/v1/tools/outcome" => Step::Drop,
        _ => Step::Close(ALLOW),
    });
    let heard = Arc::new(AtomicUsize::new(0));
    let count = heard.clone();
    let mut options = Options::new(&url, "made-up-test-token");
    options.on_report_error = Some(Arc::new(move |_| {
        count.fetch_add(1, Ordering::SeqCst);
        panic!("a handler that panics must not hide the result either");
    }));
    let client = Client::new(options).unwrap();
    let arguments = json!({});
    let mut runs = 0;
    let result: Done = client
        .guard(&ToolCall::new("test/a", "t", &arguments), |_| {
            runs += 1;
            Done::Ok(5)
        })
        .map_err(|e| panic!("{e}"));
    assert_eq!(
        (result.unwrap(), runs, heard.load(Ordering::SeqCst)),
        (1, 1, 1)
    );
}

#[test]
fn a_failed_result_check_withholds_and_says_the_tool_ran() {
    for reply in [
        r#"{"decision":"deny","reason":"secret in it"}"#,
        r#"{"decision":"allow"}"#,
        r#"{"decision":"allow","result":"text"}"#,
    ] {
        let (url, _) = stub(move |path, _| {
            Step::Close(if path == "/v1/tools/result" {
                reply
            } else {
                ALLOW
            })
        });
        let arguments = json!({});
        let result = client(&url).guard(&ToolCall::new("test/a", "t", &arguments), |_| Done::Ok(5));
        let error = result.expect_err("withheld");
        assert!(
            matches!(error, GuardError::ResultWithheld(_)),
            "{reply}: {error}"
        );
        assert!(error.to_string().contains("already ran"));
    }
}

#[test]
fn a_panicking_or_failing_tool_is_reported() {
    let (url, seen) = stub(|_, _| Step::Close(ALLOW));
    let client = client(&url);
    let arguments = json!({});
    let call = ToolCall::new("test/a", "t", &arguments);
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _: Result<i32, GuardError<String>> = client.guard(&call, |_| panic!("boom"));
    }));
    assert!(panicked.is_err());
    let paths: Vec<_> = seen
        .lock()
        .unwrap()
        .heads
        .iter()
        .map(|h| h.split(' ').nth(1).unwrap().to_owned())
        .collect();
    assert_eq!(paths, ["/v1/tools/authorize", "/v1/tools/outcome"]);
}

#[test]
fn replies_that_are_not_strictly_a_yes() {
    for reply in [
        r#"{"decision":"deny","decision":"allow"}"#,
        r#"{"decision":"allow","decision":"deny"}"#,
        r#"["allow"]"#,
        r#"["allow",null,null,null,null]"#,
        r#"{"decision":"allow"}x"#,
        r#"{"decision":"allow\u0000"}"#,
        r#"{"decision":"allow","n":NaN}"#,
        r#"{"Decision":"allow"}"#,
    ] {
        let (url, _) = stub(move |_, _| Step::Close(reply));
        let arguments = json!({});
        let result = client(&url).authorize(&ToolCall::new("test/a", "t", &arguments));
        assert!(
            matches!(result, Err(Error::Unavailable { .. })),
            "{reply}: {result:?}"
        );
    }
    for reply in [
        r#"{"decision":"allow","model":""}"#,
        r#"{"decision":"allow","model":7}"#,
        r#"{"decision":"allow","model":"m","fallbacks":[1]}"#,
    ] {
        let (url, _) = stub(move |_, _| Step::Close(reply));
        assert!(
            client(&url)
                .resolve_model(&ResolveModel::new("test/a", "chat"))
                .is_err(),
            "{reply}"
        );
    }
}

#[test]
fn connections_are_reused_and_a_lost_request_is_never_sent_again() {
    // The second request arrives on the kept connection and gets no reply.
    let (url, seen) = stub(|_, before| {
        if before == 1 {
            Step::Drop
        } else {
            Step::Keep(ALLOW)
        }
    });
    let client = client(&url);
    let usage = Usage {
        call: ModelCall::new("test/a", "m"),
        prompt_tokens: 1,
        completion_tokens: 1,
    };
    client.report_usage(&usage).unwrap();
    assert!(client.report_usage(&usage).is_err());
    assert_eq!(
        seen.lock().unwrap().heads.len(),
        2,
        "a report was sent twice"
    );
    client.report_usage(&usage).unwrap();
    client.report_usage(&usage).unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!((seen.heads.len(), seen.connections), (4, 2));
}

#[test]
fn the_environment_sets_no_proxy_and_a_proxy_needs_tls() {
    // A proxy from the environment would send this nowhere.
    for name in [
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
        "HTTPS_PROXY",
    ] {
        std::env::set_var(name, "http://127.0.0.1:1");
    }
    let (url, seen) = stub(|_, _| Step::Close(ALLOW));
    let arguments = json!({});
    client(&url)
        .authorize(&ToolCall::new("test/a", "t", &arguments))
        .unwrap();
    assert_eq!(seen.lock().unwrap().heads.len(), 1);

    let mut options = Options::new(&url, "t");
    options.proxy = Some("http://proxy.example:3128".into());
    assert!(matches!(
        Client::new(options.clone()),
        Err(Error::Config(_))
    ));
    options.base_url = "https://marshal.example".into();
    assert!(Client::new(options).is_ok());
}

struct Collect(Mutex<Vec<String>>);

impl log::Log for Collect {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, record: &log::Record) {
        self.0.lock().unwrap().push(record.args().to_string());
    }
    fn flush(&self) {}
}

static LOGS: Collect = Collect(Mutex::new(Vec::new()));

/// ureq traces request bytes as rows of hex; turn those back into text.
fn unhex(lines: &[String]) -> String {
    let mut bytes = Vec::new();
    for line in lines {
        let digits: String = line
            .chars()
            .take(40)
            .filter(|c| !c.is_whitespace())
            .collect();
        for pair in digits.as_bytes().chunks(2) {
            match u8::from_str_radix(std::str::from_utf8(pair).unwrap_or("--"), 16) {
                Ok(byte) if pair.len() == 2 => bytes.push(byte),
                _ => break,
            }
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

#[test]
fn the_token_is_sent_but_never_shown() {
    const TOKEN: &str = "made-up-token-that-must-not-show";
    let _ = log::set_logger(&LOGS);
    log::set_max_level(log::LevelFilter::Trace);
    // The server echoes the token back where text reaches an error or a log.
    let (url, seen) = stub(|_, _| Step::Close(r#"{"decision":"maybe"}"#));
    let options = Options::new(&url, TOKEN);
    let mut shown = format!("{options:?}");
    let client = Client::new(options).unwrap();
    shown += &format!("{client:?}");
    let arguments = json!({"q": "Bearer ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"});
    let error = client
        .authorize(&ToolCall::new("test/a", "t", &arguments))
        .unwrap_err();
    shown += &format!("{error} {error:?}");
    for address in [
        format!("http://user:{TOKEN}@localhost"),
        format!("ftp://{TOKEN}"),
    ] {
        let mut options = Options::new(address, TOKEN);
        options.proxy = Some(format!("http://u:{TOKEN}@proxy"));
        shown += &format!("{options:?}");
        shown += &format!("{:?}", Client::new(options).unwrap_err());
    }
    let bad = Client::new(Options::new(&url, format!("{TOKEN}\r\nX: 1"))).unwrap_err();
    shown += &format!("{bad} {bad:?}");

    assert!(
        seen.lock().unwrap().heads[0].contains(&format!("Bearer {TOKEN}\r\n")),
        "the token is not sent"
    );
    let logs = LOGS.0.lock().unwrap().clone();
    let traced = unhex(&logs);
    assert!(
        traced.contains("Bearer ~~~~"),
        "this test no longer reads ureq's trace: {traced}"
    );
    for text in [shown, logs.join("\n"), traced] {
        assert!(!text.contains(TOKEN), "{text}");
    }
}

#[test]
fn many_threads_share_one_client_and_the_service_takes_every_report() {
    let servers = Servers::start();
    let mut options = Options::new(&servers.url, &servers.token);
    let failures = Arc::new(AtomicUsize::new(0));
    let count = failures.clone();
    options.on_report_error = Some(Arc::new(move |_| {
        count.fetch_add(1, Ordering::SeqCst);
    }));
    let client = Client::new(options).unwrap();
    std::thread::scope(|scope| {
        for thread in 0..16 {
            let client = &client;
            scope.spawn(move || {
                for i in 0..10 {
                    let principal = format!("test/c{thread}");
                    let arguments = json!({"q": format!("{thread}-{i}")});
                    let call = ToolCall {
                        run_id: Some("run-1"),
                        ..ToolCall::new(&principal, "search", &arguments)
                    };
                    let result: Result<Value, GuardError<String>> =
                        client.guard(&call, |a| Ok(a.clone()));
                    assert_eq!(result.unwrap(), arguments);
                }
            });
        }
    });
    // A failed tool's report carries an error type.
    let arguments = json!({});
    let failed: Result<i32, _> = client
        .guard(&ToolCall::new("test/e", "search", &arguments), |_| {
            Err(std::fmt::Error)
        });
    assert!(matches!(failed, Err(GuardError::Tool(_))));
    assert_eq!(failures.load(Ordering::SeqCst), 0);
}

#[test]
fn a_custom_transport_and_exact_arguments() {
    struct Record(Arc<Mutex<Vec<u8>>>);
    impl Transport for Record {
        fn post(&self, _: &str, body: &[u8]) -> Result<Reply, TransportError> {
            *self.0.lock().unwrap() = body.to_vec();
            Ok(Reply {
                status: 200,
                body: ALLOW.into(),
            })
        }
    }
    let sent = Arc::new(Mutex::new(Vec::new()));
    let client = Client::with_transport(Record(sent.clone()));
    let arguments = json!({"big": u64::MAX, "low": i64::MIN, "f": 0.1, "t": "é \u{0} 😀", "deep": [[[[{"a": null}]]]]});
    client
        .authorize(&ToolCall::new("test/a", "t", &arguments))
        .unwrap();
    let body: Value = serde_json::from_slice(&sent.lock().unwrap()).unwrap();
    assert_eq!(
        body,
        json!({"principal": "test/a", "tool": "t", "arguments": arguments}),
        "unset fields are not sent"
    );
}
