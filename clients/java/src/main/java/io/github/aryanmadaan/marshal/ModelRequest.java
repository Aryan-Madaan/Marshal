package io.github.aryanmadaan.marshal;

import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * A request for the model behind a logical name. Fields left {@code null} are not sent.
 *
 * @param principal the agent asking
 * @param logicalName the route, such as "chat"
 */
public record ModelRequest(String principal, String logicalName,
        List<String> onBehalfOf, Map<String, ?> context, String runId) {
    public ModelRequest {
        Objects.requireNonNull(principal, "principal");
        Objects.requireNonNull(logicalName, "logicalName");
    }

    /** A request with only the required fields. */
    public static ModelRequest of(String principal, String logicalName) {
        return new ModelRequest(principal, logicalName, null, null, null);
    }

    public ModelRequest withOnBehalfOf(List<String> ids) {
        return new ModelRequest(principal, logicalName, ids, context, runId);
    }

    public ModelRequest withContext(Map<String, ?> values) {
        return new ModelRequest(principal, logicalName, onBehalfOf, values, runId);
    }

    public ModelRequest withRunId(String id) {
        return new ModelRequest(principal, logicalName, onBehalfOf, context, id);
    }
}
