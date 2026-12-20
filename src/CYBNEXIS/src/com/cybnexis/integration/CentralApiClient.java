package com.cybnexis.integration;

import java.io.IOException;
import java.io.ByteArrayOutputStream;
import java.net.ConnectException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpHeaders;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import javax.net.ssl.SSLParameters;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.Flow;

public final class CentralApiClient {

    private final CentralApiProperties properties;
    private final HttpClient httpClient;

    public CentralApiClient(CentralApiProperties properties) {
        this(properties, createDefaultHttpClient(properties));
    }

    private static HttpClient createDefaultHttpClient(
            CentralApiProperties properties) {
        if (properties == null) {
            throw new IllegalArgumentException("API properties are required.");
        }
        HttpClient.Builder builder = HttpClient.newBuilder()
                .connectTimeout(properties.getConnectTimeout())
                .followRedirects(HttpClient.Redirect.NEVER);
        if (WindowsRootTrustContext.isWindows()) {
            builder.sslContext(WindowsRootTrustContext.create());
        }
        SSLParameters sslParameters = new SSLParameters();
        sslParameters.setEndpointIdentificationAlgorithm("HTTPS");
        return builder.sslParameters(sslParameters).build();
    }

    public CentralApiClient(CentralApiProperties properties, HttpClient httpClient) {
        if (properties == null) throw new IllegalArgumentException("API properties are required.");
        if (httpClient == null) throw new IllegalArgumentException("HTTP client is required.");
        if (httpClient.followRedirects() != HttpClient.Redirect.NEVER) {
            throw new IllegalArgumentException(
                    "Central API requests must not follow redirects.");
        }
        this.properties = properties;
        this.httpClient = httpClient;
    }

    public boolean isEnabled() {
        return properties.isEnabled();
    }

    public CentralApiResponse get(String path) throws CentralApiException {
        return send("GET", path, null);
    }

    public CentralApiResponse authenticatedGet(String path, String accessToken)
            throws CentralApiException {
        return send("GET", path, null, accessToken);
    }

    public CentralApiResponse post(String path, String jsonBody) throws CentralApiException {
        return send("POST", path, jsonBody);
    }

    public CentralApiResponse authenticatedPost(String path, String jsonBody,
                                                String accessToken)
            throws CentralApiException {
        return send("POST", path, jsonBody, accessToken);
    }

    public CentralApiResponse put(String path, String jsonBody) throws CentralApiException {
        return send("PUT", path, jsonBody);
    }

    public CentralApiResponse patch(String path, String jsonBody) throws CentralApiException {
        return send("PATCH", path, jsonBody);
    }

    public CentralApiResponse authenticatedPatch(String path, String jsonBody,
                                                 String accessToken)
            throws CentralApiException {
        return send("PATCH", path, jsonBody, accessToken);
    }

    public CentralApiResponse delete(String path) throws CentralApiException {
        return send("DELETE", path, null);
    }

    public com.cybnexis.integration.json.JsonObject getJsonObject(String path)
            throws CentralApiException {
        return parseResponse(send("GET", path, null));
    }

    public com.cybnexis.integration.json.JsonObject postJsonObject(String path, String jsonBody)
            throws CentralApiException {
        return parseResponse(send("POST", path, jsonBody));
    }

    private com.cybnexis.integration.json.JsonObject parseResponse(CentralApiResponse response)
            throws CentralApiException {
        try {
            return com.cybnexis.integration.json.JsonParser.parseObject(response.body());
        } catch (RuntimeException ex) {
            throw new CentralApiException("MALFORMED_JSON",
                    "The central service returned malformed JSON.",
                    response.status(), ex);
        }
    }

    public CentralApiResponse send(String method, String path, String jsonBody)
            throws CentralApiException {
        return send(method, path, jsonBody, null);
    }

    public CentralApiResponse send(String method, String path, String jsonBody,
                                   String accessToken)
            throws CentralApiException {
        if (!properties.isEnabled()) {
            throw new CentralApiException("CENTRAL_API_DISABLED",
                    "Central API mode is disabled.");
        }
        if (method == null || method.isBlank()) {
            throw new IllegalArgumentException("HTTP method is required.");
        }
        URI uri = resolvePath(path);

        HttpRequest.Builder builder = HttpRequest.newBuilder(uri)
                .timeout(properties.getRequestTimeout())
                .header("Accept", "application/json")
                .header("X-Correlation-ID", newCorrelationId());
        if (accessToken != null && !accessToken.isBlank()) {
            builder.header("Authorization", "Bearer " + accessToken);
        }

        String normalizedMethod = method.toUpperCase();
        if (jsonBody == null) {
            switch (normalizedMethod) {
                case "GET" -> builder.GET();
                case "DELETE" -> builder.DELETE();
                default -> builder.method(normalizedMethod,
                        HttpRequest.BodyPublishers.noBody());
            }
        } else {
            builder.header("Content-Type", "application/json")
                    .method(normalizedMethod,
                            HttpRequest.BodyPublishers.ofString(
                                    jsonBody, StandardCharsets.UTF_8));
        }

        try {
            HttpResponse<String> response = httpClient.send(
                    builder.build(), limitedStringHandler(properties.getMaxResponseBytes()));
            Map<String, String> responseHeaders =
                    SensitiveDataRedactor.redactHeaders(singleHeaders(response.headers()));
            String body = response.body();
            if (response.statusCode() < 200 || response.statusCode() >= 300) {
                throw ApiErrorDecoder.decode(response.statusCode(), body);
            }
            return new CentralApiResponse(response.statusCode(), responseHeaders, body);
        } catch (java.net.http.HttpTimeoutException ex) {
            throw new CentralApiException("REQUEST_TIMEOUT",
                    "The central service request timed out.",
                    null, ex);
        } catch (ConnectException ex) {
            throw new CentralApiException("CONNECTION_REFUSED",
                    "The central service could not be reached.",
                    null, ex);
        } catch (IOException ex) {
            Throwable cause = ex.getCause();
            if (cause instanceof ResponseTooLargeException) {
                throw new CentralApiException("RESPONSE_TOO_LARGE",
                        "The central service response was too large.",
                        null, ex);
            }
            throw new CentralApiException("NETWORK_FAILURE",
                    "The central service network request failed.",
                    null, ex);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new CentralApiException("REQUEST_INTERRUPTED",
                    "The central service request was interrupted.",
                    null, ex);
        } catch (CompletionException ex) {
            Throwable cause = ex.getCause();
            if (cause instanceof ResponseTooLargeException) {
                throw new CentralApiException("RESPONSE_TOO_LARGE",
                        "The central service response was too large.",
                        null, ex);
            }
            throw new CentralApiException("NETWORK_FAILURE",
                    "The central service network request failed.",
                    null, ex);
        }
    }

    private URI resolvePath(String path) throws CentralApiException {
        if (path == null || path.isBlank()) {
            throw new IllegalArgumentException("API path is required.");
        }
        if (!path.startsWith("/")) {
            throw new IllegalArgumentException("API path must start with '/'.");
        }
        try {
            URI resolved = properties.getBaseUri().resolve(path);
            if (!resolved.getScheme().equalsIgnoreCase(
                    properties.getBaseUri().getScheme())
                    || !resolved.getAuthority().equalsIgnoreCase(
                            properties.getBaseUri().getAuthority())) {
                throw new IllegalArgumentException("API path escaped the configured base URL.");
            }
            return resolved;
        } catch (RuntimeException ex) {
            throw new CentralApiException("INVALID_REQUEST",
                    "The requested central API path is invalid.", null, ex);
        }
    }

    private Map<String, String> singleHeaders(HttpHeaders headers) {
        Map<String, String> values = new LinkedHashMap<>();
        headers.map().forEach((name, entries) -> {
            if (entries != null && !entries.isEmpty()) {
                values.put(name, entries.get(0));
            }
        });
        return values;
    }

    private HttpResponse.BodyHandler<String> limitedStringHandler(int maxBytes) {
        return responseInfo -> new LimitedBodySubscriber(maxBytes);
    }

    private String newCorrelationId() {
        return java.util.UUID.randomUUID().toString();
    }

    private static final class LimitedBodySubscriber
            implements HttpResponse.BodySubscriber<String> {
        private final int maxBytes;
        private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        private final CompletableFuture<String> body = new CompletableFuture<>();
        private Flow.Subscription subscription;

        private LimitedBodySubscriber(int maxBytes) {
            this.maxBytes = maxBytes;
        }

        @Override
        public CompletionStage<String> getBody() {
            return body;
        }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            this.subscription = subscription;
            subscription.request(1);
        }

        @Override
        public void onNext(List<ByteBuffer> buffers) {
            for (ByteBuffer buffer : buffers) {
                int remaining = buffer.remaining();
                if ((long) bytes.size() + remaining > maxBytes) {
                    subscription.cancel();
                    body.completeExceptionally(new ResponseTooLargeException());
                    return;
                }
                byte[] chunk = new byte[remaining];
                buffer.get(chunk);
                bytes.write(chunk, 0, chunk.length);
            }
            subscription.request(1);
        }

        @Override
        public void onError(Throwable error) {
            body.completeExceptionally(error);
        }

        @Override
        public void onComplete() {
            body.complete(new String(bytes.toByteArray(), StandardCharsets.UTF_8));
        }
    }

    private static final class ResponseTooLargeException extends RuntimeException {}
}
