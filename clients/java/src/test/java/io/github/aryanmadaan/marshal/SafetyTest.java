package io.github.aryanmadaan.marshal;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.logging.SimpleFormatter;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

@Timeout(60)
class SafetyTest {
    private static final String TOKEN = "made-up-test-token";
    private static final ToolCall CALL = ToolCall.of("test/s", "search", Map.of("q", "x"));
    private static final String ALLOW = "{\"decision\":\"allow\",\"result\":1,\"model\":\"m\"}";

    static void assertNoToken(Throwable failure, String token) {
        StringWriter trace = new StringWriter();
        failure.printStackTrace(new PrintWriter(trace));
        assertFalse(trace.toString().contains(token), "the token is in an error");
    }

    private static Transport.Reply reply(int status, String body) {
        return new Transport.Reply(status, body.getBytes(StandardCharsets.UTF_8));
    }

    private static MarshalClient.Builder fake(Transport transport) {
        return MarshalClient.builder("http://localhost:1", TOKEN).transport(transport);
    }

    private static MarshalClient.Builder at(String url) {
        return MarshalClient.builder(url, TOKEN).timeout(Duration.ofSeconds(1));
    }

    @Test
    void functionRunsOnNothingButAllow() {
        List<Transport> answers = new ArrayList<>();
        for (String body : List.of("{}", "null", "\"allow\"", "{\"decision\":\"ALLOW\"}",
                "{\"decision\":\"allow \"}", "{\"decision\":null}", "{\"decision\":[\"allow\"]}",
                "{\"decision\":\"deny\",\"decision\":\"allow\"}",
                "{\"decision\":\"allow\",\"decision\":\"allow\"}", "{\"decision\":\"allow\",\"\\u0064ecision\":\"deny\"}", "{\"decision\":\"allow\"}x",
                "{\"decision\":\"allow\",}", "{\"Decision\":\"allow\"}", "{\"decision\":\"pending\"}",
                "{\"decision\":\"pending\",\"approval_id\":\"\"}", "{\"decision\":\"allow\",\"n\":NaN}",
                "{\"decision\":\"deny\"}", "{\"decision\":\"pending\",\"approval_id\":\"a1\"}",
                "{\"decision\":\"allow\",\"pad\":\"" + "x".repeat(Json.MAX_BYTES) + "\"}")) {
            answers.add((url, headers, bytes, timeout) -> reply(200, body));
        }
        for (int status : new int[] {100, 201, 202, 204, 301, 302, 307, 400, 401, 403, 404, 500, 503}) {
            answers.add((url, headers, bytes, timeout) -> reply(status, ALLOW));
        }
        answers.add((url, headers, bytes, timeout) -> {
            throw new IOException("reset");
        });
        answers.add((url, headers, bytes, timeout) -> {
            throw new IllegalStateException("broken transport");
        });
        answers.add((url, headers, bytes, timeout) -> null);
        answers.add((url, headers, bytes, timeout) -> new Transport.Reply(200,
                new byte[] {'{', '"', (byte) 0xff, '"', ':', '1', '}'}));
        for (Transport answer : answers) {
            AtomicInteger runs = new AtomicInteger();
            MarshalException stopped = assertThrows(MarshalException.class,
                    () -> fake(answer).build().guard(CALL, () -> runs.incrementAndGet()));
            assertEquals(0, runs.get());
            assertFalse(stopped.toolRan());
            assertNoToken(stopped, TOKEN);
        }
    }

    @Test
    void tokenNeverShows() {
        MarshalClient client = fake((url, headers, body, timeout) -> {
            assertEquals("Bearer " + TOKEN, headers.get("Authorization"));
            return reply(200, "{\"decision\":\"deny\",\"reason\":\"echo " + TOKEN + "\"}");
        }).build();
        assertFalse(client.toString().contains(TOKEN));
        assertNoToken(assertThrows(RefusedException.class, () -> client.guard(CALL, () -> 1)), TOKEN);
        // A token a header can't carry is refused before the JDK gets to quote it.
        for (String bad : new String[] {TOKEN + "\n", "a b", "", null, "é" + TOKEN}) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> MarshalClient.builder("https://marshal.example", bad).build());
            assertNoToken(e, TOKEN);
        }
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> MarshalClient.builder("http://u:" + TOKEN + "@localhost", "t").build());
        assertNoToken(e, TOKEN);
        assertNoToken(assertThrows(UnavailableException.class,
                () -> at("http://127.0.0.1:1").build().authorize(CALL)), TOKEN);
    }

    @Test
    void jdkHeaderLoggingIsRefused() {
        for (String setting : new String[] {"headers", "all", "requests, Headers", "errors,ALL"}) {
            assertThrows(IllegalStateException.class, () -> HttpTransport.refuseHeaderLogging(setting), setting);
        }
        HttpTransport.refuseHeaderLogging("");
        HttpTransport.refuseHeaderLogging("errors,requests,ssl,frames:all");
        System.setProperty("jdk.httpclient.HttpClient.log", "headers");
        try {
            assertThrows(IllegalStateException.class, () -> MarshalClient.builder("http://localhost", TOKEN).build());
        } finally {
            System.clearProperty("jdk.httpclient.HttpClient.log");
        }
    }

    @Test
    void javaUtilLoggingNeverGetsTheToken() {
        Logger root = Logger.getLogger("");
        Level before = root.getLevel();
        StringBuffer logged = new StringBuffer();
        Handler capture = new Handler() {
            @Override
            public void publish(LogRecord entry) {
                logged.append(new SimpleFormatter().format(entry));
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        capture.setLevel(Level.ALL);
        root.addHandler(capture);
        root.setLevel(Level.ALL);
        try {
            MarshalClient.builder(Servers.URL, Servers.TOKEN).build().authorize(CALL.withRunId("logged"));
        } finally {
            root.setLevel(before);
            root.removeHandler(capture);
        }
        assertFalse(logged.toString().contains(Servers.TOKEN));
    }

    @Test
    void moreAddresses() {
        for (String url : new String[] {"http://127.0.0.1.example.com", "http://127.1", "http://0.0.0.0",
                "http://localhost.example.com", "http://[::ffff:127.0.0.1]", "http://localhost@marshal.example",
                "https://marshal.example?x=1", "https://marshal.example#x", "//localhost", "/path",
                "http://localhost:99999", "http://local_host", null}) {
            assertThrows(IllegalArgumentException.class, () -> MarshalClient.builder(url, "t").build(), url);
        }
        for (String url : new String[] {"HTTP://LocalHost:8787/prefix/", "http://127.9.9.9"}) {
            assertDoesNotThrow(() -> MarshalClient.builder(url, "t").build(), url);
        }
        InetSocketAddress proxy = InetSocketAddress.createUnresolved("proxy.example", 3128);
        assertThrows(IllegalArgumentException.class,
                () -> MarshalClient.builder("http://localhost", "t").proxy(proxy).build());
        assertDoesNotThrow(() -> MarshalClient.builder("https://marshal.example", "t").proxy(proxy).build());
        assertThrows(IllegalArgumentException.class,
                () -> MarshalClient.builder("http://localhost", "t").timeout(Duration.ZERO).build());
    }

    @Test
    void proxyIsUsedOnlyWhenSet() throws IOException {
        try (RawServer proxy = new RawServer((n, out) -> {
            RawServer.reply(out, ALLOW);
            return true;
        })) {
            String port = proxy.url().substring(proxy.url().lastIndexOf(':') + 1);
            System.setProperty("http.proxyHost", "127.0.0.1");
            System.setProperty("http.proxyPort", port);
            try {
                MarshalClient direct = at("http://marshal.invalid").allowPlainHttp().build();
                assertThrows(UnavailableException.class, () -> direct.authorize(CALL));
                assertEquals(0, proxy.requests.size(), "a system proxy was used");
            } finally {
                System.clearProperty("http.proxyHost");
                System.clearProperty("http.proxyPort");
            }
            MarshalClient through = at("http://marshal.invalid").allowPlainHttp()
                    .proxy(new InetSocketAddress("127.0.0.1", Integer.parseInt(port))).build();
            assertTrue(through.authorize(CALL).allowed());
            assertTrue(proxy.requests.get(0).startsWith("POST http://marshal.invalid/v1/tools/authorize "));
        }
    }

    @Test
    void nothingIsRetried() throws IOException {
        // The first connection answers once and stays open; then it is closed unanswered.
        try (RawServer server = new RawServer((n, out) -> {
            if (n == 1) {
                RawServer.reply(out, ALLOW);
                return true;
            }
            return false;
        })) {
            MarshalClient client = at(server.url()).build();
            assertTrue(client.authorize(CALL).allowed());
            assertThrows(UnavailableException.class, () -> client.authorize(CALL));
            assertEquals(2, server.requests.size());
            assertEquals(1, server.connections.get(), "the unanswered request was on a reused connection");
            assertThrows(UnavailableException.class, () -> client.reportTool(CALL, true, 1.0, null));
            assertEquals(3, server.requests.size());
        }
    }

    @Test
    void connectionsAreReused() throws IOException {
        try (RawServer server = new RawServer((n, out) -> {
            RawServer.reply(out, ALLOW);
            return true;
        })) {
            MarshalClient client = at(server.url()).build();
            for (int i = 0; i < 5; i++) {
                client.authorize(CALL);
            }
            assertEquals(5, server.requests.size());
            assertEquals(1, server.connections.get());
        }
    }

    @Test
    void timeoutAndSizeCoverTheWholeReply() throws IOException {
        try (RawServer stalled = new RawServer((n, out) -> {
            out.write("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{".getBytes(StandardCharsets.UTF_8));
            out.flush();
            Thread.sleep(30_000);
            return false;
        })) {
            long start = System.nanoTime();
            assertThrows(UnavailableException.class, () -> at(stalled.url()).build().authorize(CALL));
            assertTrue(System.nanoTime() - start < TimeUnit.SECONDS.toNanos(5));
        }
        // No Content-Length to go by: the reply just keeps coming.
        try (RawServer endless = new RawServer((n, out) -> {
            out.write("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".getBytes(StandardCharsets.UTF_8));
            byte[] chunk = ("2000\r\n" + " ".repeat(0x2000) + "\r\n").getBytes(StandardCharsets.UTF_8);
            while (true) {
                out.write(chunk);
            }
        })) {
            UnavailableException e = assertThrows(UnavailableException.class,
                    () -> MarshalClient.builder(endless.url(), TOKEN).build().authorize(CALL));
            assertTrue(e.getCause().getMessage().contains("1 MiB"), e.getCause().toString());
        }
    }

    @Test
    void interruptCancelsTheRequest() throws Exception {
        CountDownLatch arrived = new CountDownLatch(1);
        CountDownLatch dropped = new CountDownLatch(1);
        try (RawServer server = new RawServer((n, out) -> {
            arrived.countDown();
            try {
                while (true) {
                    Thread.sleep(50);
                    // Fails once the client has dropped the connection.
                    out.write("HTTP/1.1 100 Continue\r\n\r\n".getBytes(StandardCharsets.UTF_8));
                }
            } finally {
                dropped.countDown();
            }
        })) {
            MarshalClient client = MarshalClient.builder(server.url(), TOKEN).timeout(Duration.ofSeconds(30)).build();
            AtomicInteger runs = new AtomicInteger();
            AtomicReference<Object> ended = new AtomicReference<>();
            Thread caller = new Thread(() -> {
                try {
                    client.guard(CALL, () -> runs.incrementAndGet());
                } catch (CancellationException e) {
                    ended.set(Thread.currentThread().isInterrupted());
                }
            });
            caller.start();
            assertTrue(arrived.await(5, TimeUnit.SECONDS));
            caller.interrupt();
            caller.join(5000);
            assertEquals(Boolean.TRUE, ended.get(), "no CancellationException with the flag set");
            assertEquals(0, runs.get());
            assertTrue(dropped.await(10, TimeUnit.SECONDS), "the connection was left open");
        }
    }

    @Test
    void interruptedBeforehandSendsNothing() {
        AtomicInteger sent = new AtomicInteger();
        MarshalClient client = fake((url, headers, body, timeout) -> {
            sent.incrementAndGet();
            return reply(200, ALLOW);
        }).build();
        Thread.currentThread().interrupt();
        assertThrows(CancellationException.class, () -> client.authorize(CALL));
        assertTrue(Thread.interrupted());
        assertEquals(0, sent.get());
    }

    /** Records the paths asked for; {@code failing} gets HTTP 500. */
    private static Transport failing(String failing, List<String> paths, List<String> bodies) {
        return (url, headers, body, timeout) -> {
            paths.add(url.getPath());
            bodies.add(new String(body, StandardCharsets.UTF_8));
            return reply(url.getPath().equals(failing) ? 500 : 200, ALLOW);
        };
    }

    @Test
    void failedReportNeitherHidesNorRepeatsTheCall() {
        List<String> paths = new ArrayList<>();
        List<UnavailableException> told = new ArrayList<>();
        MarshalClient client = fake(failing("/v1/tools/outcome", paths, new ArrayList<>()))
                .onReportFailure(failure -> {
                    told.add(failure);
                    throw new IllegalStateException("a broken callback");
                }).build();
        AtomicInteger runs = new AtomicInteger();
        assertEquals(1L, client.guard(CALL, () -> runs.incrementAndGet()));
        assertEquals(1, runs.get());
        assertEquals(1, told.size());
        assertEquals(List.of("/v1/tools/authorize", "/v1/tools/outcome", "/v1/tools/result"), paths);
        Exception own = new Exception("checked");
        assertTrue(own == assertThrows(Exception.class, () -> client.guard(CALL, () -> {
            throw own;
        })));
    }

    @Test
    void failedResultCheckWithholdsAndSaysTheToolRan() {
        MarshalClient broken = fake(failing("/v1/tools/result", new ArrayList<>(), new ArrayList<>())).build();
        assertTrue(assertThrows(UnavailableException.class, () -> broken.guard(CALL, () -> 1)).toolRan());
        MarshalClient refusing = fake((url, headers, body, timeout) -> reply(200,
                url.getPath().endsWith("result") ? "{\"decision\":\"deny\",\"reason\":\"r\"}" : ALLOW)).build();
        assertTrue(assertThrows(RefusedException.class, () -> refusing.guard(CALL, () -> 1)).toolRan());
        MarshalClient fine = fake((url, headers, body, timeout) -> reply(200, ALLOW)).build();
        assertTrue(assertThrows(UnavailableException.class, () -> fine.guard(CALL, Object::new)).toolRan());
    }

    @Test
    void errorTypeNotMessageIsReported() {
        List<String> bodies = new ArrayList<>();
        MarshalClient client = fake(failing("", new ArrayList<>(), bodies)).build();
        assertThrows(IOException.class, () -> client.guard(CALL, () -> {
            throw new IOException("card 4111");
        }));
        assertThrows(RuntimeException.class, () -> client.guard(CALL, () -> {
            throw new RuntimeException() {
                private static final long serialVersionUID = 1L;
            };
        }));
        assertTrue(bodies.get(1).contains("\"error\":\"IOException\""));
        assertTrue(bodies.get(3).contains("\"error\":\"Exception\""));
        assertFalse(String.join("", bodies).contains("4111"));
    }

    @Test
    void interruptDuringTheToolStillReportsIt() {
        List<String> paths = new ArrayList<>();
        MarshalClient client = fake(failing("", paths, new ArrayList<>())).build();
        UnavailableException e = assertThrows(UnavailableException.class, () -> client.guard(CALL, () -> {
            Thread.currentThread().interrupt();
            return 1;
        }));
        assertTrue(Thread.interrupted());
        assertTrue(e.toolRan());
        assertEquals(List.of("/v1/tools/authorize", "/v1/tools/outcome"), paths);
    }

    @Test
    void onlySetFieldsAreSentAndArgumentsAreSnapshotted() {
        List<String> bodies = new ArrayList<>();
        MarshalClient client = fake(failing("", new ArrayList<>(), bodies)).build();
        Map<String, Object> arguments = new LinkedHashMap<>(Map.of("q", "x"));
        client.guard(ToolCall.of("test/s", "search", arguments), () -> arguments.put("q", "changed"));
        assertEquals("{\"principal\":\"test/s\",\"tool\":\"search\",\"arguments\":{\"q\":\"x\"}}", bodies.get(0));
        assertFalse(String.join("", bodies).contains("\"arguments\":{\"q\":\"changed\"}"));
        client.resolveModel(ModelRequest.of("test/s", "chat").withRunId("r1"));
        assertEquals("{\"principal\":\"test/s\",\"logical_name\":\"chat\",\"run_id\":\"r1\"}", bodies.get(3));
    }

    @Test
    void valuesSurviveTheRealServer() {
        MarshalClient client = MarshalClient.builder(Servers.URL, Servers.TOKEN).build();
        Map<String, Object> value = new LinkedHashMap<>();
        value.put("big", new BigInteger("123456789012345678901234567890"));
        value.put("long", Long.MIN_VALUE);
        value.put("decimal", new BigDecimal("19.99"));
        value.put("text", "₹ é 😀 \" \\ \n \u0000 \u2028 </x>");
        value.put("nested", List.of(List.of(Map.of("deep", true))));
        value.put("none", null);
        assertEquals(value, client.checkResult(ToolCall.of("test/j", "search", Map.of()), value));
        ToolCall pending = ToolCall.of("test/j", "refund", value);
        assertEquals(client.authorize(pending).approvalId(), client.authorize(pending).approvalId());
        ModelCaller caller = ModelCaller.of("test/j", "small").withOnBehalfOf(List.of("ann")).withRunId("r-2");
        client.reportUsage(caller, 1, 2);
        client.reportModel(caller, true, null, null);
        client.reportTool(ToolCall.of("test/j", "search", Map.of()), true, null, null);
        ModelDecision model = client.resolveModel(ModelRequest.of("test/j", "chat")
                .withOnBehalfOf(List.of("ann")).withContext(Map.of("max_output_tokens", 10)).withRunId("r-3"));
        assertTrue(model.allowed());
    }

    @Test
    void concurrentUse() throws Exception {
        MarshalClient client = MarshalClient.builder(Servers.URL, Servers.TOKEN).timeout(Duration.ofSeconds(20)).build();
        ExecutorService pool = Executors.newFixedThreadPool(16);
        try {
            List<Future<Object>> results = new ArrayList<>();
            for (int i = 0; i < 200; i++) {
                int n = i;
                results.add(pool.submit(() -> {
                    ToolCall call = ToolCall.of("test/c" + n, n % 2 == 0 ? "search" : "wipe_disk", Map.of("n", n));
                    try {
                        return client.guard(call, () -> n);
                    } catch (RefusedException e) {
                        return "refused";
                    }
                }));
            }
            for (int i = 0; i < 200; i++) {
                assertEquals(i % 2 == 0 ? (Object) (long) i : "refused", results.get(i).get());
            }
        } finally {
            pool.shutdown();
        }
    }

    @Test
    void json() {
        for (String bad : new String[] {"", "{", "[1,]", "{\"a\":1,\"a\":2}", "{a:1}", "01", "1.", ".5", "+1",
                "1e", "tru", "\"\\x\"", "\"\\u12\"", "\"\\u+123\"", "\"\t\"", "\"\\ud800\"", "// c\n1", "1 2",
                "[".repeat(100) + "]".repeat(100), "1".repeat(5000), "1e9999999999", "\ufeff{}"}) {
            assertThrows(IllegalArgumentException.class,
                    () -> Json.parse(bad.getBytes(StandardCharsets.UTF_8)), bad);
        }
        assertArrayEquals(new Object[] {0L, -1L, new BigInteger("18446744073709551616"),
                new BigDecimal("1.50"), new BigDecimal("1E+3"), "/😀"},
                ((List<?>) Json.parse(" [0,-1,18446744073709551616,1.50,1e3,\"\\/\\ud83d\\ude00\"] "
                        .getBytes(StandardCharsets.UTF_8))).toArray());
        assertEquals("[1.0,0.1,0.1,100,1.50,\"\\u000a\"]", Json.write(
                List.of(1.0, 0.1, 0.1f, new BigDecimal("100"), new BigDecimal("1.50"), "\n")));
        Map<String, Object> loop = new LinkedHashMap<>();
        loop.put("self", loop);
        for (Object bad : new Object[] {Double.NaN, Float.POSITIVE_INFINITY, new Object(), java.util.Set.of(1),
                Map.of(1, 2), "\ud800", "\udc00x", new AtomicInteger(), loop,
                new BigDecimal("0.1000000000000000000001")}) {
            assertThrows(IllegalArgumentException.class, () -> Json.write(bad), bad.getClass().toString());
        }
    }
}
