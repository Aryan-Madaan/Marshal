namespace MarshalAI;

/// <summary>Marshal stopped the call.</summary>
public abstract class MarshalException : Exception
{
    private protected MarshalException(string message, Exception? inner, bool toolRan)
        : base(toolRan ? "the tool already ran and its result is withheld: " + message : message, inner) =>
        ToolRan = toolRan;

    /// <summary>
    /// True when the tool had already run and only its result is withheld. Do not
    /// retry the call: that would run the tool again.
    /// </summary>
    public bool ToolRan { get; }
}

/// <summary>Marshal said no.</summary>
public sealed class RefusedException : MarshalException
{
    internal RefusedException(string reason, bool toolRan = false)
        : base("refused by Marshal: " + reason, null, toolRan) => Reason = reason;

    /// <summary>Why, in the service's words.</summary>
    public string Reason { get; }
}

/// <summary>A person has to approve first. Make the identical call again afterwards.</summary>
public sealed class PendingApprovalException : MarshalException
{
    internal PendingApprovalException(string approvalId, string reason)
        : base($"waiting for approval {approvalId}: {reason}", null, false)
    {
        ApprovalId = approvalId;
        Reason = reason;
    }

    /// <summary>The id a person approves.</summary>
    public string ApprovalId { get; }

    /// <summary>Why approval is needed.</summary>
    public string Reason { get; }
}

/// <summary>
/// No usable answer: Marshal could not be reached, took too long, or answered with
/// something other than a clear decision. Treat it as no.
/// </summary>
public sealed class UnavailableException : MarshalException
{
    internal UnavailableException(string message, Exception? inner = null, bool toolRan = false)
        : base(message, inner, toolRan)
    {
    }
}
