//! cargo test --release --test overhead -- --ignored --nocapture

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use common::{stub, Step};
use marshal_client::*;
use serde_json::json;

const ALLOW: &str = r#"{"decision":"allow","reason":"ok"}"#;
const N: usize = 5000;

fn median(mut run: impl FnMut()) -> Duration {
    let mut times: Vec<_> = (0..N)
        .map(|_| {
            let start = Instant::now();
            run();
            start.elapsed()
        })
        .collect();
    times.sort();
    times[N / 2]
}

#[test]
#[ignore = "a measurement, not a check"]
fn what_the_client_adds() {
    let arguments = json!({"q": "parcels"});
    let call = ToolCall::new("test/a", "search", &arguments);
    let body = serde_json::to_string(&call).unwrap();
    for (label, keep) in [
        ("new connection each time (marshal serve)", false),
        ("kept connection (behind a proxy)", true),
    ] {
        let (url, _) = stub(move |_, _| {
            if keep {
                Step::Keep(ALLOW)
            } else {
                Step::Close(ALLOW)
            }
        });
        let address = url.strip_prefix("http://").unwrap().to_owned();
        let request = format!(
            "POST /v1/tools/authorize HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer t\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let mut kept = None;
        let raw = median(|| {
            let mut stream = match kept.take() {
                Some(stream) => stream,
                None => TcpStream::connect(&address).unwrap(),
            };
            stream.set_nodelay(true).unwrap();
            stream.write_all(request.as_bytes()).unwrap();
            let mut reply = Vec::new();
            let mut chunk = [0; 1024];
            while !reply.ends_with(ALLOW.as_bytes()) {
                let n = stream.read(&mut chunk).unwrap();
                assert!(n > 0);
                reply.extend_from_slice(&chunk[..n]);
            }
            if keep {
                kept = Some(stream);
            }
        });
        let client = Client::new(Options::new(&url, "t")).unwrap();
        let ours = median(|| {
            client.authorize(&call).unwrap();
        });
        println!(
            "{label}: raw {raw:?}, client {ours:?}, added {:?}",
            ours.saturating_sub(raw)
        );
    }
}
