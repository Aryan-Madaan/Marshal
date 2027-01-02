//! Every case in clients/conformance/cases.json.

mod common;

use std::cell::Cell;
use std::collections::HashMap;
use std::time::Duration;

use common::{Servers, ROOT};
use marshal_client::*;
use serde_json::{json, Value};

fn cases() -> Value {
    serde_json::from_str(&std::fs::read_to_string(format!("{ROOT}/cases.json")).unwrap()).unwrap()
}

fn outcome<T>(result: &Result<T, Error>) -> &'static str {
    match result {
        Ok(_) => "allow",
        Err(Error::Refused { .. }) => "deny",
        Err(Error::Pending { .. }) => "pending",
        Err(Error::Unavailable { .. }) => "unavailable",
        Err(other) => panic!("{other}"),
    }
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_else(|| panic!("no {key} in {v}"))
}

fn strings(v: &Value) -> Vec<&str> {
    v.as_array().map_or_else(Vec::new, |a| {
        a.iter().map(|x| x.as_str().unwrap()).collect()
    })
}

/// Runs one case and returns (outcome, what came with it).
fn call(
    client: &Client,
    method: &str,
    args: &Value,
) -> (&'static str, HashMap<&'static str, Value>) {
    let principal = s(args, "principal");
    let delegates = strings(&args["on_behalf_of"]);
    let tool_call = || ToolCall {
        on_behalf_of: &delegates,
        context: args.get("context"),
        run_id: args.get("run_id").and_then(Value::as_str),
        ..ToolCall::new(principal, s(args, "tool"), &args["arguments"])
    };
    let model_call = || ModelCall::new(principal, s(args, "model"));
    let mut got = HashMap::new();
    let recorded = |r: Result<(), Error>| if r.is_ok() { "recorded" } else { "unavailable" };
    let name = match method {
        "authorize" => {
            let result = client.authorize(&tool_call());
            if let Err(Error::Pending { approval_id, .. }) = &result {
                got.insert("approval_id", json!(approval_id));
            }
            outcome(&result)
        }
        "checkResult" => {
            let result = client.check_result(&tool_call(), &args["result"]);
            if let Ok(value) = &result {
                got.insert("result", value.clone());
            }
            outcome(&result)
        }
        "resolveModel" => {
            let result =
                client.resolve_model(&ResolveModel::new(principal, s(args, "logical_name")));
            if let Ok(model) = &result {
                got.insert("model", json!(model.model));
                got.insert("fallbacks", json!(model.fallbacks));
            }
            outcome(&result)
        }
        "reportUsage" => recorded(client.report_usage(&Usage {
            call: model_call(),
            prompt_tokens: args["prompt_tokens"].as_u64().unwrap(),
            completion_tokens: args["completion_tokens"].as_u64().unwrap(),
        })),
        "reportModel" => recorded(client.report_model(&ModelOutcome {
            call: model_call(),
            success: args["success"].as_bool().unwrap(),
            latency_ms: args["latency_ms"].as_f64(),
            error: args["error"].as_str(),
        })),
        other => panic!("a method this test does not know: {other}"),
    };
    (name, got)
}

#[test]
fn calls() {
    let servers = Servers::start();
    let client = servers.client();
    for case in cases()["calls"].as_array().unwrap() {
        let (name, method, expect) = (s(case, "name"), s(case, "call"), &case["expect"]);
        let (first, got) = call(&client, method, &case["args"]);
        assert_eq!(first, s(expect, "outcome"), "{name}");
        if let Some(key) = expect["has"].as_str() {
            assert!(got[key].as_str().is_some_and(|v| !v.is_empty()), "{name}");
        }
        for key in ["result", "model", "fallbacks"] {
            if let Some(want) = expect.get(key) {
                assert_eq!(got.get(key), Some(want), "{name}");
            }
        }
        if let Some(repeat) = case.get("repeat") {
            let mut args = case["args"].clone();
            args.as_object_mut()
                .unwrap()
                .extend(repeat.as_object().unwrap().clone());
            let (_, again) = call(&client, method, &args);
            let key = s(expect, "same");
            assert!(got[key].is_string(), "{name}");
            assert_eq!(again[key], got[key], "{name}");
        }
    }
}

#[derive(Debug)]
struct OwnError;

#[test]
fn guard() {
    let servers = Servers::start();
    for case in cases()["guard"].as_array().unwrap() {
        let (name, args, expect) = (s(case, "name"), &case["args"], &case["expect"]);
        let base = case["base"].as_str().unwrap_or(&servers.url);
        let client = Client::new(Options::new(base, &servers.token)).unwrap();
        let runs = Cell::new(0);
        let call = ToolCall::new(s(args, "principal"), s(args, "tool"), &args["arguments"]);
        let result: Result<Value, GuardError<OwnError>> = client.guard(&call, |sent| {
            runs.set(runs.get() + 1);
            assert_eq!(sent, &args["arguments"]);
            if case["function_fails"] == true {
                return Err(OwnError);
            }
            Ok(case["function_returns"].clone())
        });
        assert_eq!(runs.get(), expect["runs"].as_i64().unwrap(), "{name}");
        match (expect["error"].as_str(), result) {
            (None, Ok(value)) => assert_eq!(value, expect["returns"], "{name}"),
            (Some("refused"), Err(GuardError::NotRun(Error::Refused { .. }))) => {}
            (Some("pending"), Err(GuardError::NotRun(Error::Pending { .. }))) => {}
            (Some("unavailable"), Err(GuardError::NotRun(Error::Unavailable { .. }))) => {}
            (Some("the function's own"), Err(GuardError::Tool(OwnError))) => {}
            (want, got) => panic!("{name}: wanted {want:?}, got {got:?}"),
        }
    }
}

#[test]
fn faults() {
    let servers = Servers::start();
    for path in cases()["faults"]["paths"].as_array().unwrap() {
        let path = path.as_str().unwrap();
        let mut options = Options::new(format!("{}{path}", servers.fault_url), &servers.token);
        options.timeout = Duration::from_secs(2);
        let client = Client::new(options).unwrap();
        let arguments = json!({});
        let call = ToolCall::new("test/f", "search", &arguments);
        assert_eq!(
            outcome(&client.authorize(&call)),
            "unavailable",
            "authorize {path}"
        );
        assert_eq!(
            outcome(&client.check_result(&call, &json!(1))),
            "unavailable",
            "checkResult {path}"
        );
        let model = client.resolve_model(&ResolveModel::new("test/f", "chat"));
        assert_eq!(outcome(&model), "unavailable", "resolveModel {path}");
        let mut runs = 0;
        let guarded: Result<i32, _> = client.guard(&call, |_| {
            runs += 1;
            Ok::<_, OwnError>(1)
        });
        assert!(
            matches!(guarded, Err(GuardError::NotRun(Error::Unavailable { .. }))),
            "guard {path}"
        );
        assert_eq!(runs, 0, "{path}");
    }
    let followed = ureq::get(format!("{}/redirected", servers.fault_url))
        .call()
        .unwrap()
        .body_mut()
        .read_to_string();
    assert_eq!(followed.unwrap(), "0", "a redirect was followed");
}

#[test]
fn construction() {
    let cases = cases();
    let addresses = |key: &str| {
        strings(&cases["construction"][key])
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    for address in addresses("accepted") {
        assert!(
            Client::new(Options::new(&address, "t")).is_ok(),
            "{address}"
        );
    }
    let refused = addresses("refused");
    for address in &refused {
        assert!(
            matches!(
                Client::new(Options::new(address, "t")),
                Err(Error::Config(_))
            ),
            "{address}"
        );
    }
    for address in &refused[..2] {
        let mut options = Options::new(address, "t");
        options.allow_insecure_http = true;
        assert!(Client::new(options).is_ok(), "{address}");
    }
}
