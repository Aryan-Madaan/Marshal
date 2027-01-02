//! The conformance servers, and a small scriptable server for what they can't do.
#![allow(dead_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

use marshal_client::{Client, Options};
use serde_json::Value;

pub const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../conformance");

pub struct Servers {
    process: Child,
    pub url: String,
    pub token: String,
    pub fault_url: String,
}

impl Servers {
    pub fn start() -> Servers {
        let python = std::env::var("MARSHAL_PYTHON").unwrap_or_else(|_| "python3".into());
        let mut process = Command::new(python)
            .arg(format!("{ROOT}/server.py"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("could not start the conformance servers");
        let mut line = String::new();
        BufReader::new(process.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let info: Value =
            serde_json::from_str(&line).expect("server.py did not start: set MARSHAL_PYTHON");
        let text = |key: &str| info[key].as_str().unwrap().to_owned();
        Servers {
            url: text("url"),
            token: text("token"),
            fault_url: text("fault_url"),
            process,
        }
    }

    pub fn client(&self) -> Client {
        Client::new(Options::new(&self.url, &self.token)).unwrap()
    }
}

impl Drop for Servers {
    fn drop(&mut self) {
        drop(self.process.stdin.take()); // it stops when its input closes
        let _ = self.process.wait();
    }
}

/// What the stub does with one request, given its path.
pub enum Step {
    /// Reply 200 with this body and keep the connection open.
    Keep(&'static str),
    /// Reply 200 with this body and say `Connection: close`.
    Close(&'static str),
    /// Read the request, then close without a word.
    Drop,
}

#[derive(Default)]
pub struct Seen {
    pub heads: Vec<String>,
    pub connections: usize,
}

/// A server on a free port. `script` picks what to do from the path and how
/// many requests came before.
pub fn stub(
    script: impl Fn(&str, usize) -> Step + Send + Sync + 'static,
) -> (String, Arc<Mutex<Seen>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Seen::default()));
    let (shared, script) = (seen.clone(), Arc::new(script));
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            shared.lock().unwrap().connections += 1;
            let (seen, script) = (shared.clone(), script.clone());
            std::thread::spawn(move || serve(stream, &seen, &*script));
        }
    });
    (url, seen)
}

fn serve(stream: TcpStream, seen: &Mutex<Seen>, script: &(impl Fn(&str, usize) -> Step + ?Sized)) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut stream = stream;
    loop {
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            if reader.read_line(&mut head).unwrap_or(0) == 0 {
                return;
            }
        }
        let length = head
            .lines()
            .find_map(|l| {
                l.to_ascii_lowercase()
                    .strip_prefix("content-length:")
                    .map(|v| v.trim().parse().unwrap())
            })
            .unwrap_or(0);
        let mut body = vec![0; length];
        if reader.read_exact(&mut body).is_err() {
            return;
        }
        let path = head.split_whitespace().nth(1).unwrap().to_owned();
        let before = {
            let mut seen = seen.lock().unwrap();
            seen.heads.push(head);
            seen.heads.len() - 1
        };
        let (reply, close) = match script(&path, before) {
            Step::Keep(body) => (body, false),
            Step::Close(body) => (body, true),
            Step::Drop => return,
        };
        let connection = if close { "close" } else { "keep-alive" };
        let text = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: {connection}\r\n\r\n{reply}",
            reply.len()
        );
        if stream.write_all(text.as_bytes()).is_err() || close {
            return;
        }
    }
}
