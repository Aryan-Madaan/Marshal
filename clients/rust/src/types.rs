use serde::Serialize;
use serde_json::Value;

// The request types are the wire format: a field left unset is not sent.

/// A tool call to be decided. `arguments` is sent exactly as it is, and an
/// approval is bound to it.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct ToolCall<'a> {
    /// The agent making the call, for example `support/session-1`.
    pub principal: &'a str,
    /// The tool's name, as the service config knows it.
    pub tool: &'a str,
    /// The arguments, a JSON object.
    pub arguments: &'a Value,
    /// Who the agent acts for, nearest first.
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    pub on_behalf_of: &'a [&'a str],
    /// Facts the policies may use, such as `{"jurisdiction": "EU"}`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<&'a Value>,
    /// Groups the calls of one run in the audit trail.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<&'a str>,
}

impl<'a> ToolCall<'a> {
    /// A call with no delegation, context or run id.
    pub fn new(principal: &'a str, tool: &'a str, arguments: &'a Value) -> Self {
        ToolCall {
            principal,
            tool,
            arguments,
            on_behalf_of: &[],
            context: None,
            run_id: None,
        }
    }
}

/// What happened when an allowed tool ran.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct ToolOutcome<'a> {
    /// The call that was authorized.
    #[serde(flatten)]
    pub call: ToolCall<'a>,
    /// Whether the tool succeeded.
    pub success: bool,
    /// How long it took.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<f64>,
    /// The error's type name, never its message.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<&'a str>,
}

/// A request for a model to use.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct ResolveModel<'a> {
    /// The agent asking.
    pub principal: &'a str,
    /// The name the policy routes, for example `chat`.
    pub logical_name: &'a str,
    /// Who the agent acts for, nearest first.
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    pub on_behalf_of: &'a [&'a str],
    /// Facts the policies may use.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<&'a Value>,
    /// Groups the calls of one run in the audit trail.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<&'a str>,
}

impl<'a> ResolveModel<'a> {
    /// A request with no delegation, context or run id.
    pub fn new(principal: &'a str, logical_name: &'a str) -> Self {
        ResolveModel {
            principal,
            logical_name,
            on_behalf_of: &[],
            context: None,
            run_id: None,
        }
    }
}

/// The agent and model a report is about.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct ModelCall<'a> {
    /// The agent that made the call.
    pub principal: &'a str,
    /// The model it used.
    pub model: &'a str,
    /// Who the agent acted for, nearest first.
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    pub on_behalf_of: &'a [&'a str],
    /// Groups the calls of one run in the audit trail.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<&'a str>,
}

impl<'a> ModelCall<'a> {
    /// A model call with no delegation or run id.
    pub fn new(principal: &'a str, model: &'a str) -> Self {
        ModelCall {
            principal,
            model,
            on_behalf_of: &[],
            run_id: None,
        }
    }
}

/// Tokens a model call used, so budgets can be charged.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Usage<'a> {
    /// The call.
    #[serde(flatten)]
    pub call: ModelCall<'a>,
    /// Tokens sent.
    pub prompt_tokens: u64,
    /// Tokens received.
    pub completion_tokens: u64,
}

/// Whether a model call worked, so breakers can react.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct ModelOutcome<'a> {
    /// The call.
    #[serde(flatten)]
    pub call: ModelCall<'a>,
    /// Whether it succeeded.
    pub success: bool,
    /// How long it took.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<f64>,
    /// The error's type name, never its message.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<&'a str>,
}

/// Marshal said yes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allowed {
    /// Marshal's reason.
    pub reason: String,
}

/// The model to use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Model {
    /// The model's name; never empty.
    pub model: String,
    /// Others the policy allows, in order.
    pub fallbacks: Vec<String>,
    /// Marshal's reason.
    pub reason: String,
}
