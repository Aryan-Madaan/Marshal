use std::fmt;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::de::{DeserializeOwned, Deserializer};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Error, GuardError};
use crate::transport::{check_address, HttpTransport, Transport, MAX_REPLY_BYTES};
use crate::types::*;

type ReportHandler = Arc<dyn Fn(&Error) + Send + Sync>;

/// How to reach Marshal. Start with [`Options::new`] and change what you need.
#[derive(Clone)]
pub struct Options {
    /// The service's address. `http://` is accepted for loopback only.
    pub base_url: String,
    /// The client's bearer token, from `marshal-ai serve-token`.
    pub token: String,
    /// Total time one request may take. Default 5 seconds.
    pub timeout: Duration,
    /// Accept `http://` to another machine. The token then travels unencrypted.
    pub allow_insecure_http: bool,
    /// A proxy URL. None (the default) means no proxy, whatever the environment says.
    pub proxy: Option<String>,
    /// PEM certificates to trust *instead of* the public roots, for a private CA.
    pub ca_pem: Option<Vec<u8>>,
    /// Told about a report that failed inside [`Client::guard`].
    pub on_report_error: Option<ReportHandler>,
}

impl Options {
    /// The defaults for this address and token.
    pub fn new(base_url: impl Into<String>, token: impl Into<String>) -> Self {
        Options {
            base_url: base_url.into(),
            token: token.into(),
            timeout: Duration::from_secs(5),
            allow_insecure_http: false,
            proxy: None,
            ca_pem: None,
            on_report_error: None,
        }
    }
}

impl fmt::Debug for Options {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The address and proxy may carry credentials when they are wrong.
        f.debug_struct("Options")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// A connection to Marshal. Share one between threads; it reuses connections
/// when the server allows it.
pub struct Client {
    transport: Box<dyn Transport>,
    on_report_error: Option<ReportHandler>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

/// The parts of any reply that are read. Serde refuses a field that is repeated.
#[derive(Deserialize)]
struct Answer {
    decision: Option<Value>,
    reason: Option<Value>,
    approval_id: Option<Value>,
    model: Option<Value>,
    fallbacks: Option<Value>,
    // Present-but-null and absent differ.
    #[serde(default, deserialize_with = "present")]
    result: Option<Value>,
}

fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}

fn unavailable(detail: &str) -> Error {
    Error::Unavailable {
        detail: detail.to_owned(),
    }
}

fn text(value: Option<Value>) -> Option<String> {
    match value {
        Some(Value::String(s)) => Some(s),
        _ => None,
    }
}

/// The decision, which has to be an exact string; `reason` is informational.
fn decide(mut answer: Answer) -> Result<(Answer, String), Error> {
    let reason = text(answer.reason.take()).unwrap_or_default();
    match answer.decision.as_ref().and_then(Value::as_str) {
        Some("allow") => Ok((answer, reason)),
        Some("deny") => Err(Error::Refused { reason }),
        Some("pending") => match text(answer.approval_id) {
            Some(approval_id) => Err(Error::Pending {
                approval_id,
                reason,
            }),
            None => Err(unavailable("a pending reply without an approval_id")),
        },
        _ => Err(unavailable("a reply without a known decision")),
    }
}

/// `pending` is only an answer to `authorize`.
fn no_pending(error: Error) -> Error {
    match error {
        Error::Pending { .. } => unavailable("an unexpected pending reply"),
        other => other,
    }
}

/// An error's type name, reduced to what the service accepts. Never its message.
fn type_label<E>() -> &'static str {
    let name = std::any::type_name::<E>();
    let name = name.split('<').next().unwrap_or("");
    let name = name.rsplit("::").next().unwrap_or("");
    let plain = !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if plain {
        name
    } else {
        "Error"
    }
}

fn label(error: Option<&str>) -> Option<&str> {
    let ok = |e: &str| {
        !e.is_empty()
            && e.len() <= 128
            && e.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
    };
    error.map(|e| if ok(e) { e } else { "Error" })
}

impl Client {
    /// Checks the address, token and certificates. Nothing is sent yet.
    pub fn new(options: Options) -> Result<Self, Error> {
        check_address(&options)?;
        let transport = HttpTransport::new(&options)?;
        Ok(Client {
            transport: Box::new(transport),
            on_report_error: options.on_report_error,
        })
    }

    /// A client over your own [`Transport`], mainly for tests.
    pub fn with_transport(transport: impl Transport + 'static) -> Self {
        Client {
            transport: Box::new(transport),
            on_report_error: None,
        }
    }

    fn post(&self, path: &str, request: &impl Serialize) -> Result<Vec<u8>, Error> {
        let body = serde_json::to_vec(request)
            .map_err(|_| unavailable("the request could not be encoded"))?;
        let reply = self
            .transport
            .post(path, &body)
            .map_err(|e| Error::Unavailable { detail: e.0 })?;
        if reply.status != 200 {
            return Err(Error::Unavailable {
                detail: format!("HTTP {}", reply.status),
            });
        }
        if reply.body.len() > MAX_REPLY_BYTES {
            return Err(unavailable("reply over 1 MiB"));
        }
        Ok(reply.body)
    }

    fn ask(&self, path: &str, request: &impl Serialize) -> Result<Answer, Error> {
        let body = self.post(path, request)?;
        // Serde would also read a struct from an array, so insist on an object.
        if body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
            return Err(unavailable("reply is not a JSON object"));
        }
        serde_json::from_slice(&body).map_err(|_| unavailable("reply is not valid JSON"))
    }

    /// Whether the tool call may run. `Ok` means yes; every `Err` means no.
    pub fn authorize(&self, call: &ToolCall<'_>) -> Result<Allowed, Error> {
        let (_, reason) = decide(self.ask("/v1/tools/authorize", call)?)?;
        Ok(Allowed { reason })
    }

    /// What of a tool's result the agent may see. Give it only what comes back.
    pub fn check_result(&self, call: &ToolCall<'_>, result: &Value) -> Result<Value, Error> {
        #[derive(Serialize)]
        struct Request<'a> {
            #[serde(flatten)]
            call: &'a ToolCall<'a>,
            result: &'a Value,
        }
        let answer = self.ask("/v1/tools/result", &Request { call, result })?;
        let (answer, _) = decide(answer).map_err(no_pending)?;
        answer
            .result
            .ok_or_else(|| unavailable("an allow reply without a result"))
    }

    /// Records how a tool call went.
    pub fn report_tool(&self, outcome: &ToolOutcome<'_>) -> Result<(), Error> {
        let mut outcome = *outcome;
        outcome.error = label(outcome.error);
        self.post("/v1/tools/outcome", &outcome).map(drop)
    }

    /// Which model to use.
    pub fn resolve_model(&self, request: &ResolveModel<'_>) -> Result<Model, Error> {
        let answer = self.ask("/v1/models/resolve", request)?;
        let (answer, reason) = decide(answer).map_err(no_pending)?;
        let model = text(answer.model).filter(|m| !m.is_empty());
        let model = model.ok_or_else(|| unavailable("an allow reply without a model"))?;
        let fallbacks = match answer.fallbacks {
            None => Vec::new(),
            Some(list) => serde_json::from_value(list)
                .map_err(|_| unavailable("fallbacks is not a list of names"))?,
        };
        Ok(Model {
            model,
            fallbacks,
            reason,
        })
    }

    /// Charges the tokens a model call used.
    pub fn report_usage(&self, usage: &Usage<'_>) -> Result<(), Error> {
        self.post("/v1/models/usage", usage).map(drop)
    }

    /// Records how a model call went.
    pub fn report_model(&self, outcome: &ModelOutcome<'_>) -> Result<(), Error> {
        let mut outcome = *outcome;
        outcome.error = label(outcome.error);
        self.post("/v1/models/outcome", &outcome).map(drop)
    }

    /// Runs a tool under Marshal: asks, runs `tool` only on "allow", reports
    /// the outcome, and returns the result as Marshal lets it through.
    ///
    /// `tool` gets the arguments that were authorized. Use those.
    pub fn guard<R, E>(
        &self,
        call: &ToolCall<'_>,
        tool: impl FnOnce(&Value) -> Result<R, E>,
    ) -> Result<R, GuardError<E>>
    where
        R: Serialize + DeserializeOwned,
    {
        self.authorize(call).map_err(GuardError::NotRun)?;
        let started = Instant::now();
        let report = |success, error| {
            let latency_ms = Some(started.elapsed().as_secs_f64() * 1000.0);
            if let Err(failed) = self.report_tool(&ToolOutcome {
                call: *call,
                success,
                latency_ms,
                error,
            }) {
                if let Some(handler) = &self.on_report_error {
                    // The tool has run: a panicking handler must not hide that.
                    let _ = catch_unwind(AssertUnwindSafe(|| handler(&failed)));
                }
            }
        };
        let value = match catch_unwind(AssertUnwindSafe(|| tool(call.arguments))) {
            Ok(Ok(value)) => value,
            Ok(Err(error)) => {
                report(false, Some(type_label::<E>()));
                return Err(GuardError::Tool(error));
            }
            Err(panic) => {
                report(false, Some("panic"));
                resume_unwind(panic);
            }
        };
        report(true, None);
        let withheld = |detail| GuardError::ResultWithheld(unavailable(detail));
        let value =
            serde_json::to_value(value).map_err(|_| withheld("the result could not be encoded"))?;
        let checked = self
            .check_result(call, &value)
            .map_err(GuardError::ResultWithheld)?;
        serde_json::from_value(checked)
            .map_err(|_| withheld("the checked result no longer fits its type"))
    }
}
