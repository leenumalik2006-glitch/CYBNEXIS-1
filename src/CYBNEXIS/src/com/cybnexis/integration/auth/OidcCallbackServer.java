package com.cybnexis.integration.auth;

import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

public final class OidcCallbackServer implements AutoCloseable {

    private final HttpServer server;
    private final CompletableFuture<Map<String, String>> result =
            new CompletableFuture<>();
    private volatile boolean cancelled;

    private OidcCallbackServer(HttpServer server) {
        this.server = server;
    }

    public static OidcCallbackServer start() throws IOException {
        HttpServer server = HttpServer.create(
                new InetSocketAddress("127.0.0.1", 0), 0);
        OidcCallbackServer callback = new OidcCallbackServer(server);
        server.createContext("/cybnexis/callback", exchange -> {
            if (!"/cybnexis/callback".equals(exchange.getRequestURI().getPath())) {
                exchange.sendResponseHeaders(404, -1);
                exchange.close();
                return;
            }
            if (!"GET".equals(exchange.getRequestMethod())) {
                exchange.getResponseHeaders().set("Allow", "GET");
                exchange.sendResponseHeaders(405, -1);
                exchange.close();
                return;
            }
            Map<String, String> parameters;
            try {
                parameters = query(exchange.getRequestURI().getRawQuery());
            } catch (IllegalArgumentException ex) {
                exchange.sendResponseHeaders(400, -1);
                exchange.close();
                callback.result.completeExceptionally(
                        new IllegalStateException("OIDC callback query was invalid.", ex));
                return;
            }
            byte[] response;
            if (parameters.containsKey("error")
                    || parameters.containsKey("code")) {
                response = ("<html><body>CYBNEXIS authentication callback received. "
                        + "You may close this window.</body></html>")
                        .getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set(
                        "Content-Type", "text/html; charset=UTF-8");
                exchange.sendResponseHeaders(200, response.length);
                exchange.getResponseBody().write(response);
                callback.result.complete(parameters);
            } else {
                response = "Invalid callback.".getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(400, response.length);
                exchange.getResponseBody().write(response);
                callback.result.completeExceptionally(
                        new IllegalStateException("OIDC callback was incomplete."));
            }
            exchange.close();
        });
        server.start();
        return callback;
    }

    public String getRedirectUri() {
        return "http://127.0.0.1:" + server.getAddress().getPort()
                + "/cybnexis/callback";
    }

    public Map<String, String> awaitCallback(String expectedState,
                                             Duration timeout)
            throws IOException, InterruptedException {
        try {
            Map<String, String> parameters =
                    result.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
            String state = parameters.get("state");
            if (state == null || expectedState == null
                    || !MessageDigest.isEqual(
                            state.getBytes(StandardCharsets.UTF_8),
                            expectedState.getBytes(StandardCharsets.UTF_8))) {
                throw new IllegalStateException(
                        "OIDC state validation failed.");
            }
            if (parameters.containsKey("error")) {
                throw new IllegalStateException(
                        "OIDC authorization was cancelled or denied.");
            }
            String code = parameters.get("code");
            if (code == null || code.isBlank()) {
                throw new IllegalStateException(
                        "OIDC callback did not contain an authorization code.");
            }
            return parameters;
        } catch (TimeoutException ex) {
            throw new IOException("OIDC callback timed out.", ex);
        } catch (ExecutionException ex) {
            Throwable cause = ex.getCause();
            if (cause instanceof IOException io) throw io;
            if (cause instanceof InterruptedException interrupted) {
                throw interrupted;
            }
            throw new IllegalStateException(
                    "OIDC callback validation failed.", cause);
        }
    }

    public void cancel() {
        cancelled = true;
        if (!result.isDone()) {
            result.completeExceptionally(
                    new IllegalStateException("OIDC authorization was cancelled."));
        }
    }

    public boolean isCancelled() {
        return cancelled;
    }

    @Override
    public void close() {
        server.stop(0);
    }

    private static Map<String, String> query(String rawQuery) {
        Map<String, String> values = new LinkedHashMap<>();
        if (rawQuery == null || rawQuery.isBlank()) return values;
        for (String pair : rawQuery.split("&")) {
            int separator = pair.indexOf('=');
            String name = separator >= 0 ? pair.substring(0, separator) : pair;
            String value = separator >= 0 ? pair.substring(separator + 1) : "";
            String decodedName = decode(name);
            if (values.putIfAbsent(decodedName, decode(value)) != null) {
                throw new IllegalArgumentException("Duplicate OIDC callback parameter.");
            }
        }
        return values;
    }

    private static String decode(String value) {
        return URLDecoder.decode(value, StandardCharsets.UTF_8);
    }
}
