package io.github.aryanmadaan.marshal;

import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * One tool call to be decided. Fields left {@code null} are not sent.
 *
 * @param principal the agent making the call
 * @param tool the tool's name
 * @param arguments JSON values only: Map, List, String, Number, Boolean, null
 * @param onBehalfOf who the agent acts for, nearest first
 * @param context values for the context keys the service declares
 * @param runId groups the calls of one run in the audit trail
 */
public record ToolCall(String principal, String tool, Map<String, ?> arguments,
        List<String> onBehalfOf, Map<String, ?> context, String runId) {
    public ToolCall {
        Objects.requireNonNull(principal, "principal");
        Objects.requireNonNull(tool, "tool");
        Objects.requireNonNull(arguments, "arguments");
    }

    /** A call with only the required fields. */
    public static ToolCall of(String principal, String tool, Map<String, ?> arguments) {
        return new ToolCall(principal, tool, arguments, null, null, null);
    }

    public ToolCall withOnBehalfOf(List<String> ids) {
        return new ToolCall(principal, tool, arguments, ids, context, runId);
    }

    public ToolCall withContext(Map<String, ?> values) {
        return new ToolCall(principal, tool, arguments, onBehalfOf, values, runId);
    }

    public ToolCall withRunId(String id) {
        return new ToolCall(principal, tool, arguments, onBehalfOf, context, id);
    }
}
