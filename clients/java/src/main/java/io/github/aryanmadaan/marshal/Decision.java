package io.github.aryanmadaan.marshal;

/**
 * The answer to {@link MarshalClient#authorize}. No answer at all is an
 * {@link UnavailableException}, not a Decision.
 *
 * @param approvalId set when the outcome is {@link Outcome#PENDING}
 */
public record Decision(Outcome outcome, String reason, String approvalId) {
    /** True only for {@link Outcome#ALLOW}. Act on nothing else. */
    public boolean allowed() {
        return outcome == Outcome.ALLOW;
    }
}
