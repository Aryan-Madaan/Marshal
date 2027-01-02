package io.github.aryanmadaan.marshal;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.regex.Pattern;

/** Checks the configured address before a token is ever sent to it. */
final class Endpoint {
    // Strict on purpose: "127.0.0.1.example.com" and "127.1" are not loopback here.
    private static final Pattern LOOPBACK_V4 =
            Pattern.compile("127(\\.(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){3}");

    private Endpoint() {}

    /** The base address without a trailing slash. Errors never quote it: it may hold a password. */
    static String check(String url, boolean allowPlainHttp, boolean proxied) {
        URI uri;
        try {
            uri = new URI(url);
        } catch (URISyntaxException | NullPointerException e) {
            throw new IllegalArgumentException("the Marshal address is not a URL");
        }
        String scheme = uri.getScheme();
        boolean https = "https".equalsIgnoreCase(scheme);
        if (!https && !"http".equalsIgnoreCase(scheme)) {
            throw new IllegalArgumentException("the Marshal address must start with https:// or http://");
        }
        String host = uri.getHost();
        if (host == null || uri.getRawUserInfo() != null || uri.getRawQuery() != null
                || uri.getRawFragment() != null || uri.getPort() > 65535) {
            throw new IllegalArgumentException(
                    "the Marshal address must be scheme://host[:port][/path], without user, query or fragment");
        }
        if (!https && !allowPlainHttp) {
            if (!isLoopback(host)) {
                throw new IllegalArgumentException(
                        "plain http would send the token in the clear: use https, or set allowPlainHttp");
            }
            if (proxied) {
                throw new IllegalArgumentException(
                        "plain http through a proxy shows it the token: use https, or set allowPlainHttp");
            }
        }
        String base = uri.toString();
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        return base;
    }

    private static boolean isLoopback(String host) {
        return host.equalsIgnoreCase("localhost") || host.equals("[::1]")
                || host.equals("[0:0:0:0:0:0:0:1]") || LOOPBACK_V4.matcher(host).matches();
    }
}
