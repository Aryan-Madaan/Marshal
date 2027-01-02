package io.github.aryanmadaan.marshal;

import java.io.IOException;
import java.net.URI;
import java.time.Duration;
import java.util.Map;

/**
 * Sends one POST. Replace it to test your code without a server.
 *
 * <p>An implementation must not follow redirects or retry, must finish or
 * throw within {@code timeout}, and must not log the headers: they carry the
 * token.
 */
@FunctionalInterface
public interface Transport {
    Reply post(URI url, Map<String, String> headers, byte[] body, Duration timeout)
            throws IOException, InterruptedException;

    /** An HTTP status and body. */
    record Reply(int status, byte[] body) {}
}
