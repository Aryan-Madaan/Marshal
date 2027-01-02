package io.github.aryanmadaan.marshal;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CancellationException;
import java.util.function.Consumer;
import java.util.regex.Pattern;

/**
 * Asks a Marshal decision service ({@code marshal-ai serve}) and obeys it. It
 * holds no rules of its own.
 *
 * <p>Thread safe; make one and share it.
 *
 * <p>Every method throws {@link UnavailableException} when there is no usable
 * answer. Interrupting the calling thread cancels the request and throws
 * {@link CancellationException}, leaving the interrupt flag set.
 */
public final class MarshalClient {
    private static final Pattern TOKEN = Pattern.compile("[\\x21-\\x7e]+");
    private static final Pattern TYPE_NAME = Pattern.compile("[A-Za-z0-9_.:-]{1,128}");

    private final String base;
    private final String token;
    private final Duration timeout;
    private final Transport transport;
    private final Consumer<UnavailableException> onReportFailure;

    private MarshalClient(Builder builder) {
        base = Endpoint.check(builder.url, builder.allowPlainHttp, builder.proxy != null);
        // Checked here because the JDK quotes a bad header value in its error.
        if (builder.token == null || !TOKEN.matcher(builder.token).matches()) {
            throw new IllegalArgumentException("the token must be non-empty printable ASCII without spaces");
        }
        if (builder.timeout.isZero() || builder.timeout.isNegative()) {
            throw new IllegalArgumentException("the timeout must be positive");
        }
        if (builder.transport != null && builder.proxy != null) {
            throw new IllegalArgumentException("a proxy has no effect on your own transport: set one of them");
        }
        token = builder.token;
        timeout = builder.timeout;
        transport = builder.transport != null ? builder.transport : new HttpTransport(builder.proxy);
        onReportFailure = builder.onReportFailure;
    }

    /**
     * @param url the service's address; plain http is accepted only on loopback
     * @param token the token from {@code marshal-ai serve-token}
     */
    public static Builder builder(String url, String token) {
        return new Builder(url, token);
    }

    /** Settings for a {@link MarshalClient}. */
    public static final class Builder {
        private final String url;
        private final String token;
        private Duration timeout = Duration.ofSeconds(5);
        private InetSocketAddress proxy;
        private Transport transport;
        private boolean allowPlainHttp;
        private Consumer<UnavailableException> onReportFailure = failure -> {};

        private Builder(String url, String token) {
            this.url = url;
            this.token = token;
        }

        /** Total time for one request. Default 5 seconds. */
        public Builder timeout(Duration value) {
            timeout = Objects.requireNonNull(value);
            return this;
        }

        /** Use this HTTP proxy. Without it no proxy is used, whatever the system says. */
        public Builder proxy(InetSocketAddress value) {
            proxy = value;
            return this;
        }

        /** Permit plain http beyond loopback. The token then travels unencrypted. */
        public Builder allowPlainHttp() {
            allowPlainHttp = true;
            return this;
        }

        /** Replace the HTTP layer, for tests. */
        public Builder transport(Transport value) {
            transport = value;
            return this;
        }

        /** Told when {@link #guard} could not report what a tool call did. */
        public Builder onReportFailure(Consumer<UnavailableException> value) {
            onReportFailure = Objects.requireNonNull(value);
            return this;
        }

        /** @throws IllegalArgumentException for an unsafe or unusable setting */
        public MarshalClient build() {
            return new MarshalClient(this);
        }
    }

    /** Asks whether a tool call may go ahead. Check {@link Decision#allowed()}. */
    public Decision authorize(ToolCall call) {
        return authorize(call, body(call));
    }

    /**
     * Sends what a tool returned to be checked. Give the agent only the value
     * this returns: secrets and hidden instructions are blanked out of it.
     *
     * @throws RefusedException if the result must not be used
     */
    public Object checkResult(ToolCall call, Object result) {
        return checkResult(body(call), result);
    }

    /**
     * Records how a tool call went.
     *
     * @param latencyMs may be {@code null}
     * @param errorType the error's type name, never its message; may be {@code null}
     */
    public void reportTool(ToolCall call, boolean success, Double latencyMs, String errorType) {
        reportTool(body(call), success, latencyMs, errorType);
    }

    /** Asks which model to use. Check {@link ModelDecision#allowed()}. */
    public ModelDecision resolveModel(ModelRequest request) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("principal", request.principal());
        body.put("logical_name", request.logicalName());
        put(body, "on_behalf_of", request.onBehalfOf());
        put(body, "context", request.context());
        put(body, "run_id", request.runId());
        Map<?, ?> reply = post("/v1/models/resolve", body);
        String reason = reason(reply);
        if ("deny".equals(reply.get("decision"))) {
            return new ModelDecision(Outcome.DENY, null, List.of(), reason);
        }
        if (!"allow".equals(reply.get("decision")) || !(reply.get("model") instanceof String model) || model.isEmpty()) {
            throw unclear();
        }
        List<String> fallbacks = new ArrayList<>();
        Object listed = reply.get("fallbacks");
        if (listed != null) {
            if (!(listed instanceof List<?> list)) {
                throw unclear();
            }
            for (Object item : list) {
                if (!(item instanceof String name) || name.isEmpty()) {
                    throw unclear();
                }
                fallbacks.add(name);
            }
        }
        return new ModelDecision(Outcome.ALLOW, model, List.copyOf(fallbacks), reason);
    }

    /** Records the tokens a model call used, so budgets are charged. */
    public void reportUsage(ModelCaller caller, long promptTokens, long completionTokens) {
        Map<String, Object> body = body(caller);
        body.put("prompt_tokens", promptTokens);
        body.put("completion_tokens", completionTokens);
        post("/v1/models/usage", body);
    }

    /**
     * Records how a model call went.
     *
     * @param latencyMs may be {@code null}
     * @param errorType the error's type name, never its message; may be {@code null}
     */
    public void reportModel(ModelCaller caller, boolean success, Double latencyMs, String errorType) {
        Map<String, Object> body = body(caller);
        outcome(body, success, latencyMs, errorType);
        post("/v1/models/outcome", body);
    }

    /**
     * Runs a tool under Marshal: asks first, runs it only on "allow", reports
     * the outcome, has the result checked and returns the checked result. The
     * function runs at most once. Its own exceptions reach you unchanged.
     *
     * @return the checked result, as Map, List, String, Long, BigInteger,
     *     BigDecimal, Boolean or null: numbers may not have the Java type the
     *     function returned, so read them as {@link Number}
     * @throws RefusedException if refused
     * @throws PendingApprovalException if a person has to approve first
     * @throws UnavailableException if Marshal gave no usable answer
     */
    public <E extends Exception> Object guard(ToolCall call, ToolFunction<E> function) throws E {
        Objects.requireNonNull(function, "function");
        // Written once, so later changes to the maps don't change what is reported.
        Map<String, Object> body = body(call);
        Decision decision = authorize(call, body);
        if (decision.outcome() == Outcome.PENDING) {
            throw new PendingApprovalException(decision.approvalId(), decision.reason());
        }
        if (!decision.allowed()) {
            throw new RefusedException(decision.reason(), false);
        }
        long start = System.nanoTime();
        Object result;
        try {
            result = function.run();
        } catch (Throwable failure) {
            report(body, start, failure);
            throw failure;
        }
        report(body, start, null);
        try {
            return checkResult(body, result);
        } catch (RefusedException e) {
            throw new RefusedException(e.reason(), true);
        } catch (UnavailableException e) {
            throw new UnavailableException(e.getMessage(), e.getCause(), true);
        } catch (CancellationException e) {
            throw new UnavailableException("interrupted before the result was checked", e, true);
        } catch (IllegalArgumentException e) {
            throw new UnavailableException("the result cannot be sent to be checked: " + e.getMessage(), e, true);
        }
    }

    /** Reports after the tool ran, even if the thread was interrupted meanwhile. Never throws. */
    private void report(Map<String, Object> call, long start, Throwable failure) {
        boolean interrupted = Thread.interrupted();
        try {
            reportTool(call, failure == null, (System.nanoTime() - start) / 1e6, typeName(failure));
        } catch (RuntimeException e) {
            UnavailableException unavailable = e instanceof UnavailableException u
                    ? u : new UnavailableException("the outcome was not reported", e);
            try {
                onReportFailure.accept(unavailable);
            } catch (RuntimeException ignored) {
                // The callback must not hide the result of a tool that already ran.
            }
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private static String typeName(Throwable failure) {
        if (failure == null) {
            return null;
        }
        String name = failure.getClass().getSimpleName();
        return TYPE_NAME.matcher(name).matches() ? name : "Exception";
    }

    private Decision authorize(ToolCall call, Map<String, Object> body) {
        Map<?, ?> reply = post("/v1/tools/authorize", body);
        String reason = reason(reply);
        Object decision = reply.get("decision");
        if ("allow".equals(decision)) {
            return new Decision(Outcome.ALLOW, reason, null);
        }
        if ("deny".equals(decision)) {
            return new Decision(Outcome.DENY, reason, null);
        }
        if ("pending".equals(decision) && reply.get("approval_id") instanceof String id && !id.isEmpty()) {
            return new Decision(Outcome.PENDING, reason, scrub(id));
        }
        throw unclear();
    }

    private Object checkResult(Map<String, Object> call, Object result) {
        Map<String, Object> body = new LinkedHashMap<>(call);
        body.put("result", result);
        Map<?, ?> reply = post("/v1/tools/result", body);
        if ("deny".equals(reply.get("decision"))) {
            throw new RefusedException(reason(reply), false);
        }
        if (!"allow".equals(reply.get("decision")) || !reply.containsKey("result")) {
            throw unclear();
        }
        return reply.get("result");
    }

    private void reportTool(Map<String, Object> call, boolean success, Double latencyMs, String errorType) {
        Map<String, Object> body = new LinkedHashMap<>(call);
        outcome(body, success, latencyMs, errorType);
        post("/v1/tools/outcome", body);
    }

    private static void outcome(Map<String, Object> body, boolean success, Double latencyMs, String errorType) {
        body.put("success", success);
        put(body, "latency_ms", latencyMs);
        put(body, "error", errorType);
    }

    private static Map<String, Object> body(ToolCall call) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("principal", call.principal());
        body.put("tool", call.tool());
        body.put("arguments", new Json.Raw(Json.write(call.arguments())));
        put(body, "on_behalf_of", call.onBehalfOf());
        put(body, "context", call.context() == null ? null : new Json.Raw(Json.write(call.context())));
        put(body, "run_id", call.runId());
        return body;
    }

    private static Map<String, Object> body(ModelCaller caller) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("principal", caller.principal());
        body.put("model", caller.model());
        put(body, "on_behalf_of", caller.onBehalfOf());
        put(body, "run_id", caller.runId());
        return body;
    }

    private static void put(Map<String, Object> body, String name, Object value) {
        if (value != null) {
            body.put(name, value);
        }
    }

    /** The one place a request is sent: anything but 200 with a JSON object is "no". */
    private Map<?, ?> post(String path, Map<String, Object> body) {
        byte[] bytes = Json.write(body).getBytes(StandardCharsets.UTF_8);
        if (Thread.currentThread().isInterrupted()) {
            throw new CancellationException("interrupted before the request was sent");
        }
        Transport.Reply reply;
        try {
            reply = transport.post(URI.create(base + path),
                    Map.of("Authorization", "Bearer " + token, "Content-Type", "application/json"),
                    bytes, timeout);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new CancellationException("interrupted while waiting for Marshal");
        } catch (IOException | RuntimeException e) {
            throw new UnavailableException("Marshal is unavailable: " + e.getClass().getSimpleName(), e);
        }
        if (reply == null || reply.body() == null) {
            throw new UnavailableException("Marshal is unavailable: the transport gave no reply", null);
        }
        if (reply.status() != 200) {
            throw new UnavailableException("Marshal is unavailable: HTTP " + reply.status(), null);
        }
        Object parsed;
        try {
            parsed = Json.parse(reply.body());
        } catch (IllegalArgumentException e) {
            throw new UnavailableException("Marshal is unavailable: the reply is not acceptable JSON", e);
        }
        if (!(parsed instanceof Map<?, ?> object)) {
            throw unclear();
        }
        return object;
    }

    private static UnavailableException unclear() {
        return new UnavailableException("Marshal is unavailable: the reply is not a clear decision", null);
    }

    private String reason(Map<?, ?> reply) {
        return reply.get("reason") instanceof String text ? scrub(text) : "";
    }

    /** Server text ends up in exceptions, so a token echoed back is blanked. */
    private String scrub(String text) {
        return text.replace(token, "[token]");
    }

    /** Names the address only. */
    @Override
    public String toString() {
        return "MarshalClient[" + base + "]";
    }
}
