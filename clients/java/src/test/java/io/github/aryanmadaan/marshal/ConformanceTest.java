package io.github.aryanmadaan.marshal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

/** Every entry of clients/conformance/cases.json. */
class ConformanceTest {
    private static MarshalClient client(String base) {
        return MarshalClient.builder(base, Servers.TOKEN).timeout(Duration.ofSeconds(2)).build();
    }

    @SuppressWarnings("unchecked")
    private static <T> T get(Object map, String key) {
        return (T) ((Map<String, Object>) map).get(key);
    }

    private static ToolCall toolCall(Map<String, Object> args) {
        return new ToolCall(get(args, "principal"), get(args, "tool"), get(args, "arguments"),
                get(args, "on_behalf_of"), get(args, "context"), get(args, "run_id"));
    }

    private static ModelCaller caller(Map<String, Object> args) {
        return ModelCaller.of(get(args, "principal"), get(args, "model"));
    }

    /** What one call came to, in the words cases.json uses. */
    private static Map<String, Object> run(MarshalClient client, String method, Map<String, Object> args) {
        Map<String, Object> got = new LinkedHashMap<>();
        try {
            switch (method) {
                case "authorize" -> {
                    Decision decision = client.authorize(toolCall(args));
                    got.put("outcome", decision.outcome().name().toLowerCase());
                    if (decision.approvalId() != null) {
                        got.put("approval_id", decision.approvalId());
                    }
                }
                case "checkResult" -> {
                    got.put("result", client.checkResult(toolCall(args), args.get("result")));
                    got.put("outcome", "allow");
                }
                case "resolveModel" -> {
                    ModelDecision decision = client.resolveModel(
                            ModelRequest.of(get(args, "principal"), get(args, "logical_name")));
                    got.put("outcome", decision.outcome().name().toLowerCase());
                    if (decision.allowed()) {
                        got.put("model", decision.model());
                        got.put("fallbacks", decision.fallbacks());
                    }
                }
                case "reportUsage" -> {
                    client.reportUsage(caller(args), get(args, "prompt_tokens"), get(args, "completion_tokens"));
                    got.put("outcome", "recorded");
                }
                case "reportModel" -> {
                    client.reportModel(caller(args), get(args, "success"),
                            ((Number) get(args, "latency_ms")).doubleValue(), get(args, "error"));
                    got.put("outcome", "recorded");
                }
                default -> throw new AssertionError("unknown call " + method);
            }
        } catch (RefusedException e) {
            got.put("outcome", "deny");
        } catch (UnavailableException e) {
            got.put("outcome", "unavailable");
        }
        return got;
    }

    @Test
    void calls() throws IOException {
        MarshalClient client = client(Servers.URL);
        List<Map<String, Object>> cases = get(Servers.cases(), "calls");
        for (Map<String, Object> test : cases) {
            String name = get(test, "name");
            Map<String, Object> expect = get(test, "expect");
            Map<String, Object> args = get(test, "args");
            Map<String, Object> got = run(client, get(test, "call"), args);
            for (String key : List.of("outcome", "result", "model", "fallbacks")) {
                if (expect.containsKey(key)) {
                    assertEquals(expect.get(key), got.get(key), name + ": " + key);
                }
            }
            if (expect.containsKey("has")) {
                assertNotNull(got.get(expect.get("has")), name);
            }
            if (expect.containsKey("same")) {
                Map<String, Object> again = new LinkedHashMap<>(args);
                again.putAll(get(test, "repeat"));
                Object id = got.get(expect.get("same"));
                assertNotNull(id, name);
                assertEquals(id, run(client, get(test, "call"), again).get(expect.get("same")), name);
            }
        }
        assertEquals(12, cases.size(), "a new case needs no change here, but check it ran");
    }

    @TestFactory
    List<DynamicTest> guard() throws IOException {
        List<DynamicTest> tests = new ArrayList<>();
        List<Map<String, Object>> cases = get(Servers.cases(), "guard");
        for (Map<String, Object> test : cases) {
            tests.add(DynamicTest.dynamicTest(get(test, "name"), () -> {
                MarshalClient client = client(test.containsKey("base") ? get(test, "base") : Servers.URL);
                Map<String, Object> expect = get(test, "expect");
                AtomicInteger runs = new AtomicInteger();
                IllegalStateException own = new IllegalStateException("boom");
                ToolFunction<RuntimeException> function = () -> {
                    runs.incrementAndGet();
                    if (test.containsKey("function_fails")) {
                        throw own;
                    }
                    return test.get("function_returns");
                };
                ToolCall call = toolCall(get(test, "args"));
                Object error = expect.get("error");
                if (error == null) {
                    assertEquals(expect.get("returns"), client.guard(call, function));
                } else if (error.equals("the function's own")) {
                    assertSame(own, assertThrows(IllegalStateException.class, () -> client.guard(call, function)));
                } else {
                    Class<? extends MarshalException> type = switch ((String) error) {
                        case "refused" -> RefusedException.class;
                        case "pending" -> PendingApprovalException.class;
                        case "unavailable" -> UnavailableException.class;
                        default -> throw new AssertionError("unknown error " + error);
                    };
                    assertThrows(type, () -> client.guard(call, function));
                }
                assertEquals((long) expect.get("runs"), runs.get());
            }));
        }
        return tests;
    }

    @TestFactory
    List<DynamicTest> faults() throws IOException {
        List<String> paths = get(get(Servers.cases(), "faults"), "paths");
        List<DynamicTest> tests = new ArrayList<>();
        for (String path : paths) {
            tests.add(DynamicTest.dynamicTest(path, () -> {
                MarshalClient client = client(Servers.FAULT_URL + path);
                ToolCall call = ToolCall.of("test/f", "search", Map.of());
                assertThrows(UnavailableException.class, () -> client.authorize(call));
                assertThrows(UnavailableException.class, () -> client.checkResult(call, 1));
                assertThrows(UnavailableException.class, () -> client.resolveModel(ModelRequest.of("test/f", "chat")));
                AtomicInteger runs = new AtomicInteger();
                UnavailableException stopped = assertThrows(UnavailableException.class,
                        () -> client.guard(call, () -> runs.incrementAndGet()));
                assertEquals(0, runs.get());
                SafetyTest.assertNoToken(stopped, Servers.TOKEN);
                assertEquals(0, Servers.redirected());
            }));
        }
        return tests;
    }

    @TestFactory
    List<DynamicTest> construction() throws IOException {
        Object construction = get(Servers.cases(), "construction");
        List<String> refused = get(construction, "refused");
        List<String> accepted = get(construction, "accepted");
        List<DynamicTest> tests = new ArrayList<>();
        for (int i = 0; i < refused.size(); i++) {
            String url = refused.get(i);
            boolean unlockedByOption = i < 2;
            tests.add(DynamicTest.dynamicTest("refused " + url, () -> {
                assertThrows(IllegalArgumentException.class, () -> MarshalClient.builder(url, "t").build());
                MarshalClient.Builder plain = MarshalClient.builder(url, "t").allowPlainHttp();
                if (unlockedByOption) {
                    plain.build();
                } else {
                    assertThrows(IllegalArgumentException.class, plain::build);
                }
            }));
        }
        for (String url : accepted) {
            tests.add(DynamicTest.dynamicTest("accepted " + url, () -> MarshalClient.builder(url, "t").build()));
        }
        return tests;
    }
}
