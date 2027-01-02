package io.github.aryanmadaan.marshal;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/** The default {@link Transport}, on the JDK's {@link HttpClient}. */
final class HttpTransport implements Transport {
    private final HttpClient http;

    HttpTransport(InetSocketAddress proxy) {
        refuseHeaderLogging(System.getProperty("jdk.httpclient.HttpClient.log", ""));
        http = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .followRedirects(HttpClient.Redirect.NEVER)
                // Without this the JDK picks up system proxy properties.
                .proxy(proxy == null ? HttpClient.Builder.NO_PROXY : ProxySelector.of(proxy))
                .build();
    }

    /** The JDK's "headers" and "all" settings print Authorization as it is; nothing can redact it. */
    static void refuseHeaderLogging(String setting) {
        for (String part : setting.split(",")) {
            String name = part.trim();
            if (name.equalsIgnoreCase("headers") || name.equalsIgnoreCase("all")) {
                throw new IllegalStateException("jdk.httpclient.HttpClient.log would write the Marshal token "
                        + "to the log: remove \"headers\" and \"all\" from it");
            }
        }
    }

    @Override
    public Reply post(URI url, Map<String, String> headers, byte[] body, Duration timeout)
            throws IOException, InterruptedException {
        HttpRequest.Builder request = HttpRequest.newBuilder(url)
                .POST(HttpRequest.BodyPublishers.ofByteArray(body));
        headers.forEach(request::header);
        // HttpRequest.timeout stops at the response headers, so the whole
        // exchange is timed here. Cancelling the future drops the connection.
        CompletableFuture<HttpResponse<byte[]>> sent =
                http.sendAsync(request.build(), info -> new Bounded());
        try {
            HttpResponse<byte[]> response = sent.get(timeout.toNanos(), TimeUnit.NANOSECONDS);
            return new Reply(response.statusCode(), response.body());
        } catch (TimeoutException e) {
            throw new HttpTimeoutException("no complete reply within " + timeout.toMillis() + " ms");
        } catch (ExecutionException e) {
            if (e.getCause() instanceof IOException io) {
                throw io;
            }
            throw new IOException("request failed", e.getCause());
        } finally {
            sent.cancel(true); // does nothing once the reply is complete
        }
    }

    /** Collects a reply body and gives up past 1 MiB. */
    private static final class Bounded implements HttpResponse.BodySubscriber<byte[]> {
        private final CompletableFuture<byte[]> done = new CompletableFuture<>();
        private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        private Flow.Subscription subscription;

        @Override
        public CompletionStage<byte[]> getBody() {
            return done;
        }

        @Override
        public void onSubscribe(Flow.Subscription s) {
            subscription = s;
            s.request(Long.MAX_VALUE);
        }

        @Override
        public void onNext(List<ByteBuffer> buffers) {
            for (ByteBuffer buffer : buffers) {
                if (done.isDone()) {
                    return;
                }
                if (buffer.remaining() > Json.MAX_BYTES - bytes.size()) {
                    subscription.cancel();
                    done.completeExceptionally(new IOException("reply is larger than 1 MiB"));
                    return;
                }
                byte[] chunk = new byte[buffer.remaining()];
                buffer.get(chunk);
                bytes.writeBytes(chunk);
            }
        }

        @Override
        public void onError(Throwable error) {
            done.completeExceptionally(error);
        }

        @Override
        public void onComplete() {
            done.complete(bytes.toByteArray());
        }
    }
}
