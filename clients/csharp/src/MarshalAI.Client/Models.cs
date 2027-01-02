using System.Text.Json.Nodes;

namespace MarshalAI;

/// <summary>One tool call to be decided. Properties left null are not sent.</summary>
/// <param name="Principal">The agent making the call.</param>
/// <param name="Tool">The tool's name.</param>
/// <param name="Arguments">The arguments, which an approval is bound to.</param>
public sealed record ToolCall(string Principal, string Tool, JsonObject Arguments)
{
    /// <summary>Who the agent acts for, nearest first.</summary>
    public IReadOnlyList<string>? OnBehalfOf { get; init; }

    /// <summary>Values for the context keys the service declares.</summary>
    public JsonObject? Context { get; init; }

    /// <summary>Groups the calls of one run in the audit trail.</summary>
    public string? RunId { get; init; }
}

/// <summary>A request for the model behind a logical name. Properties left null are not sent.</summary>
/// <param name="Principal">The agent asking.</param>
/// <param name="LogicalName">The route, such as "chat".</param>
public sealed record ModelRequest(string Principal, string LogicalName)
{
    /// <summary>Who the agent acts for, nearest first.</summary>
    public IReadOnlyList<string>? OnBehalfOf { get; init; }

    /// <summary>Values for the context keys the service declares.</summary>
    public JsonObject? Context { get; init; }

    /// <summary>Groups the calls of one run in the audit trail.</summary>
    public string? RunId { get; init; }
}

/// <summary>Who used which model, for usage and outcome reports.</summary>
/// <param name="Principal">The agent that made the model call.</param>
/// <param name="Model">The model that was called.</param>
public sealed record ModelCaller(string Principal, string Model)
{
    /// <summary>Who the agent acts for, nearest first.</summary>
    public IReadOnlyList<string>? OnBehalfOf { get; init; }

    /// <summary>Groups the calls of one run in the audit trail.</summary>
    public string? RunId { get; init; }
}

/// <summary>What Marshal answered. Only <see cref="Allow"/> means go.</summary>
public enum Outcome
{
    /// <summary>No. First, so that a default value never means go.</summary>
    Deny,

    /// <summary>Go ahead.</summary>
    Allow,

    /// <summary>Waiting for a person to approve.</summary>
    Pending,
}

/// <summary>The answer to an authorize request. No answer at all is an <see cref="UnavailableException"/>.</summary>
/// <param name="Outcome">Allow, deny or pending.</param>
/// <param name="Reason">Why, in the service's words.</param>
/// <param name="ApprovalId">Set when pending.</param>
public sealed record Decision(Outcome Outcome, string Reason, string? ApprovalId)
{
    /// <summary>True only for <see cref="Outcome.Allow"/>. Act on nothing else.</summary>
    public bool Allowed => Outcome == Outcome.Allow;
}

/// <summary>The answer to a model request.</summary>
/// <param name="Outcome">Allow or deny.</param>
/// <param name="Model">The model to call; null unless allowed.</param>
/// <param name="Fallbacks">Other allowed models, in order.</param>
/// <param name="Reason">Why, in the service's words.</param>
public sealed record ModelDecision(Outcome Outcome, string? Model, IReadOnlyList<string> Fallbacks, string Reason)
{
    /// <summary>True only for <see cref="Outcome.Allow"/>.</summary>
    public bool Allowed => Outcome == Outcome.Allow;
}
