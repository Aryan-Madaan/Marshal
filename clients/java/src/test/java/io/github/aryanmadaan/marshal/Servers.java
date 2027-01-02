package io.github.aryanmadaan.marshal;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

/** The servers of clients/conformance/server.py, started once for the whole test run. */
final class Servers {
    static final Path CONFORMANCE = Path.of("..", "conformance").toAbsolutePath().normalize();
    static final String URL;
    static final String TOKEN;
    static final String FAULT_URL;

    static {
        try {
            String python = System.getenv().getOrDefault("MARSHAL_PYTHON", "python3");
            Process process = new ProcessBuilder(python, CONFORMANCE.resolve("server.py").toString())
                    .redirectError(ProcessBuilder.Redirect.INHERIT)
                    .start();
            // The server stops when its input closes, which also happens if this JVM dies.
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                try {
                    process.getOutputStream().close();
                } catch (IOException ignored) {
                    process.destroy();
                }
            }));
            String line = new BufferedReader(
                    new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8)).readLine();
            if (line == null) {
                throw new IllegalStateException("the test server did not start; set MARSHAL_PYTHON");
            }
            Map<?, ?> info = (Map<?, ?>) Json.parse(line.getBytes(StandardCharsets.UTF_8));
            URL = (String) info.get("url");
            TOKEN = (String) info.get("token");
            FAULT_URL = (String) info.get("fault_url");
        } catch (IOException e) {
            throw new IllegalStateException("the test server did not start; set MARSHAL_PYTHON", e);
        }
    }

    private Servers() {}

    static Object cases() throws IOException {
        return Json.parse(Files.readAllBytes(CONFORMANCE.resolve("cases.json")));
    }

    static long redirected() throws IOException, InterruptedException {
        HttpResponse<String> response = HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create(FAULT_URL + "/redirected")).build(),
                HttpResponse.BodyHandlers.ofString());
        return Long.parseLong(response.body());
    }
}
