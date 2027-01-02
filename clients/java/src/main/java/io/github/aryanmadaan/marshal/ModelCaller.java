package io.github.aryanmadaan.marshal;

import java.util.List;
import java.util.Objects;

/**
 * Who used which model, for {@link MarshalClient#reportUsage} and
 * {@link MarshalClient#reportModel}. Fields left {@code null} are not sent.
 */
public record ModelCaller(String principal, String model, List<String> onBehalfOf, String runId) {
    public ModelCaller {
        Objects.requireNonNull(principal, "principal");
        Objects.requireNonNull(model, "model");
    }

    public static ModelCaller of(String principal, String model) {
        return new ModelCaller(principal, model, null, null);
    }

    public ModelCaller withOnBehalfOf(List<String> ids) {
        return new ModelCaller(principal, model, ids, runId);
    }

    public ModelCaller withRunId(String id) {
        return new ModelCaller(principal, model, onBehalfOf, id);
    }
}
