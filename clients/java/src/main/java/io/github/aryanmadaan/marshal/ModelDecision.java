package io.github.aryanmadaan.marshal;

import java.util.List;

/**
 * The answer to {@link MarshalClient#resolveModel}.
 *
 * @param model the model to call; {@code null} unless allowed
 * @param fallbacks other allowed models, in order
 */
public record ModelDecision(Outcome outcome, String model, List<String> fallbacks, String reason) {
    /** True only for {@link Outcome#ALLOW}. */
    public boolean allowed() {
        return outcome == Outcome.ALLOW;
    }
}
