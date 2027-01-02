package io.github.aryanmadaan.marshal;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;

/** Not a test. Prints what the client adds over the bare request; see README.md. */
public final class Overhead {
    // Each round opens two connections; many more would run a machine out of ports.
    private static final int WARMUP = 2000;
    private static final int ROUNDS = 2000;

    public static void main(String[] args) throws Exception {
        ToolCall call = ToolCall.of("test/b", "search", Map.of("q", "parcels", "limit", 10));
        String body = "{\"principal\":\"test/b\",\"tool\":\"search\",\"arguments\":{\"q\":\"parcels\",\"limit\":10}}";
        HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();
        HttpRequest request = HttpRequest.newBuilder(URI.create(Servers.URL + "/v1/tools/authorize"))
                .header("Authorization", "Bearer " + Servers.TOKEN)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
        MarshalClient client = MarshalClient.builder(Servers.URL, Servers.TOKEN).build();
        long[] raw = new long[ROUNDS];
        long[] ours = new long[ROUNDS];
        for (int i = -WARMUP; i < ROUNDS; i++) {
            long a = System.nanoTime();
            if (http.send(request, HttpResponse.BodyHandlers.ofByteArray()).statusCode() != 200) {
                throw new AssertionError();
            }
            long b = System.nanoTime();
            if (!client.authorize(call).allowed()) {
                throw new AssertionError();
            }
            long c = System.nanoTime();
            if (i >= 0) {
                raw[i] = b - a;
                ours[i] = c - b;
            }
        }
        print("raw request", raw);
        print("client.authorize", ours);

        // Without the network: everything the client itself does.
        byte[] allow = "{\"decision\":\"allow\",\"reason\":\"risk tier low\"}".getBytes(StandardCharsets.UTF_8);
        MarshalClient offline = MarshalClient.builder("http://localhost:1", "t")
                .transport((url, headers, bytes, timeout) -> new Transport.Reply(200, allow))
                .build();
        int calls = 200_000;
        for (int round = 0; round < 3; round++) {
            long start = System.nanoTime();
            for (int i = 0; i < calls; i++) {
                offline.authorize(call);
            }
            System.out.printf("without the network: %.2f us per authorize%n",
                    (System.nanoTime() - start) / 1e3 / calls);
        }
    }

    private static void print(String name, long[] nanos) {
        Arrays.sort(nanos);
        System.out.printf("%-18s median %7.1f us   p99 %7.1f us%n", name,
                nanos[nanos.length / 2] / 1e3, nanos[nanos.length * 99 / 100] / 1e3);
    }
}
