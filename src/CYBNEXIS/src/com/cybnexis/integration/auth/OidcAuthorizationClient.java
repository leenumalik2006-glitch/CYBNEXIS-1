package com.cybnexis.integration.auth;

import com.cybnexis.integration.WindowsRootTrustContext;
import com.cybnexis.integration.json.JsonObject;
import com.cybnexis.integration.json.JsonParser;

import java.awt.Desktop;
import java.awt.GraphicsEnvironment;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.SecureRandom;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import java.util.logging.Logger;
import javax.swing.SwingUtilities;

public final class OidcAuthorizationClient {

    private static final Logger LOG =
            Logger.getLogger(OidcAuthorizationClient.class.getName());

    @FunctionalInterface
    interface BrowserLauncher {
        void launch(URI authorizationUri) throws Exception;
    }

    private final OidcDesktopProperties properties;
    private final HttpClient httpClient;
    private final Consumer<URI> browserOpener;

    public OidcAuthorizationClient(OidcDesktopProperties properties) {
        this(properties, createHttpClient(), OidcAuthorizationClient::openSystemBrowser);
    }

    public OidcAuthorizationClient(OidcDesktopProperties properties,
                                   HttpClient httpClient) {
        this(properties, httpClient, OidcAuthorizationClient::openSystemBrowser);
    }

    OidcAuthorizationClient(OidcDesktopProperties properties,
                           HttpClient httpClient,
                           Consumer<URI> browserOpener) {
        if (properties == null) throw new IllegalArgumentException("OIDC properties are required.");
        if (httpClient == null) throw new IllegalArgumentException("HTTP client is required.");
        if (httpClient.followRedirects() != HttpClient.Redirect.NEVER) {
            throw new IllegalArgumentException(
                    "OIDC HTTP requests must not follow redirects.");
        }
        if (browserOpener == null) throw new IllegalArgumentException("Browser opener is required.");
        this.properties = properties;
        this.httpClient = httpClient;
        this.browserOpener = browserOpener;
    }

    private static HttpClient createHttpClient() {
        HttpClient.Builder builder = HttpClient.newBuilder()
                .connectTimeout(java.time.Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NEVER);
        if (WindowsRootTrustContext.isWindows()) {
            builder.sslContext(WindowsRootTrustContext.create());
        }
        return builder.build();
    }

    public OidcSession authorize() throws Exception {
        if (!properties.enabled()) {
            throw new IllegalStateException("OIDC desktop authentication is disabled.");
        }
        validateProviderMetadata();
        PkceChallenge pkce = PkceChallenge.generate();
        String state = randomUrlSafe(32);
        String nonce = randomUrlSafe(32);

        try (OidcCallbackServer callback = OidcCallbackServer.start()) {
            URI authorizationUri = authorizationUri(
                    pkce.challenge(), state, nonce, callback.getRedirectUri());
            browserOpener.accept(authorizationUri);

            Map<String, String> callbackParameters =
                    callback.awaitCallback(state, properties.callbackTimeout());
            String code = callbackParameters.get("code");
            TokenResponse tokens = exchangeCode(
                    code, pkce.verifier(), callback.getRedirectUri());
            JwtClaims idClaims = validateIdToken(
                    tokens.idToken(), nonce);
            Set<String> roles = extractRoles(idClaims.root(),
                    properties.roleClaim());
            OidcSession session = new OidcSession();
            session.update(tokens.accessToken(), tokens.refreshToken(),
                    tokens.idToken(), idClaims.subject(),
                    Instant.now().plusSeconds(tokens.expiresIn()), roles);
            return session;
        }
    }

    public OidcSession refresh(OidcSession session) throws Exception {
        if (session == null) {
            throw new IllegalStateException("No refresh token is available.");
        }
        OidcSession.RefreshSnapshot snapshot = session.refreshSnapshot();
        if (snapshot.refreshToken() == null || snapshot.refreshToken().isBlank()) {
            throw new IllegalStateException("No refresh token is available.");
        }
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "refresh_token");
        form.put("refresh_token", snapshot.refreshToken());
        form.put("client_id", properties.clientId());
        TokenResponse tokens = postToken(form);
        JwtClaims idClaims = tokens.idToken() == null
                ? null : validateIdToken(tokens.idToken(), null);

        String subject = idClaims != null
                ? idClaims.subject() : snapshot.subject();
        Instant expiresAt = Instant.now().plusSeconds(tokens.expiresIn());
        Set<String> roles = idClaims != null
                ? extractRoles(idClaims.root(), properties.roleClaim())
                : snapshot.roles();
        if (idClaims != null
                && !java.util.Objects.equals(snapshot.subject(), idClaims.subject())) {
            throw new IOException("OIDC refresh response subject changed.");
        }
        String refreshToken = tokens.refreshToken() == null
                ? snapshot.refreshToken() : tokens.refreshToken();
        boolean updated = session.updateIfUnchanged(snapshot.revision(),
                tokens.accessToken(), refreshToken,
                tokens.idToken() == null ? snapshot.idToken() : tokens.idToken(),
                subject, expiresAt, roles);
        if (!updated) {
            throw new IllegalStateException(
                    "The OIDC session changed while refresh was in progress.");
        }
        return session;
    }

    public boolean revoke(OidcSession session)
            throws IOException, InterruptedException {
        if (session == null) return true;
        String refreshToken = session.getRefreshToken();
        session.clear();
        return revokeRefreshToken(refreshToken);
    }

    public boolean revokeRefreshToken(String refreshToken)
            throws IOException, InterruptedException {
        if (refreshToken == null || refreshToken.isBlank()) return true;
        if (properties.revocationEndpoint() == null
                || properties.revocationEndpoint().isBlank()) return false;

        Map<String, String> form = new LinkedHashMap<>();
        form.put("token", refreshToken);
        form.put("token_type_hint", "refresh_token");
        form.put("client_id", properties.clientId());
        HttpResponse<String> response = httpClient.send(
                HttpRequest.newBuilder(URI.create(properties.revocationEndpoint()))
                        .timeout(java.time.Duration.ofSeconds(10))
                        .header("Content-Type", "application/x-www-form-urlencoded")
                        .header("Accept", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(
                                form(form), StandardCharsets.UTF_8))
                        .build(),
                HttpResponse.BodyHandlers.ofString());
        return response.statusCode() >= 200 && response.statusCode() < 300;
    }

    public boolean logout(OidcSession session) {
        if (session == null) return true;
        try {
            return revoke(session);
        } catch (IOException ex) {
            session.clear();
            return false;
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            session.clear();
            return false;
        }
    }

    private void validateProviderMetadata() throws IOException, InterruptedException {
        String issuer = properties.issuer().replaceAll("/+$", "");
        URI discoveryUri = URI.create(
                issuer + "/.well-known/openid-configuration");
        HttpResponse<InputStream> response = httpClient.send(
                HttpRequest.newBuilder(discoveryUri)
                        .timeout(java.time.Duration.ofSeconds(10))
                        .header("Accept", "application/json")
                        .GET()
                        .build(),
                HttpResponse.BodyHandlers.ofInputStream());
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            response.body().close();
            throw new IOException(
                    "OIDC discovery endpoint returned HTTP "
                            + response.statusCode() + ".");
        }

        String body;
        try (InputStream input = response.body()) {
            byte[] bytes = input.readNBytes(65_537);
            if (bytes.length > 65_536) {
                throw new IOException("OIDC discovery metadata exceeded its size limit.");
            }
            body = new String(bytes, StandardCharsets.UTF_8);
        }

        JsonObject metadata;
        try {
            metadata = JsonParser.parseObject(body);
        } catch (RuntimeException ex) {
            throw new IOException("OIDC discovery metadata was malformed.", ex);
        }
        if (!properties.issuer().equals(metadata.getString("issuer"))) {
            throw new IOException("OIDC discovery issuer did not match configuration.");
        }
        requireSupported(metadata.get("response_types_supported"), "code",
                "OIDC provider does not advertise Authorization Code support.");
        requireSupported(metadata.get("code_challenge_methods_supported"), "S256",
                "OIDC provider does not advertise PKCE S256 support.");
        validateDiscoveredEndpoint(metadata, "authorization_endpoint",
                properties.authorizationEndpoint());
        validateDiscoveredEndpoint(metadata, "token_endpoint",
                properties.tokenEndpoint());
        validateDiscoveredEndpoint(metadata, "jwks_uri",
                properties.jwkSetEndpoint());
        if (properties.revocationEndpoint() != null
                && !properties.revocationEndpoint().isBlank()) {
            validateDiscoveredEndpoint(metadata, "revocation_endpoint",
                    properties.revocationEndpoint());
        }
    }

    private void requireSupported(Object values, String required,
                                  String errorMessage) throws IOException {
        if (!(values instanceof List<?> supported)
                || !supported.contains(required)) {
            throw new IOException(errorMessage);
        }
    }

    private void validateDiscoveredEndpoint(JsonObject metadata, String name,
                                            String configuredValue)
            throws IOException {
        String discoveredValue = metadata.getString(name);
        if (discoveredValue == null || discoveredValue.isBlank()) {
            throw new IOException("OIDC discovery metadata is missing " + name + ".");
        }
        try {
            URI discovered = URI.create(discoveredValue);
            URI configured = URI.create(configuredValue);
            if (!"https".equalsIgnoreCase(discovered.getScheme())
                    || discovered.getHost() == null
                    || discovered.getUserInfo() != null
                    || discovered.getQuery() != null
                    || discovered.getFragment() != null
                    || !discovered.normalize().equals(configured.normalize())) {
                throw new IOException(
                        "OIDC discovery " + name + " did not match configuration.");
            }
        } catch (IllegalArgumentException ex) {
            throw new IOException(
                    "OIDC discovery " + name + " was not a valid HTTPS URI.", ex);
        }
    }

    private URI authorizationUri(String challenge, String state, String nonce,
                                 String redirectUri) {
        Map<String, String> parameters = new LinkedHashMap<>();
        parameters.put("response_type", "code");
        parameters.put("client_id", properties.clientId());
        parameters.put("redirect_uri", redirectUri);
        parameters.put("scope", properties.scopes());
        parameters.put("code_challenge", challenge);
        parameters.put("code_challenge_method", "S256");
        parameters.put("state", state);
        parameters.put("nonce", nonce);
        parameters.put("audience", properties.audience());

        String separator = properties.authorizationEndpoint().contains("?") ? "&" : "?";
        return URI.create(properties.authorizationEndpoint()
                + separator + form(parameters));
    }

    private TokenResponse exchangeCode(String code, String verifier,
                                       String redirectUri) throws Exception {
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "authorization_code");
        form.put("code", code);
        form.put("redirect_uri", redirectUri);
        form.put("client_id", properties.clientId());
        form.put("code_verifier", verifier);
        return postToken(form);
    }

    private TokenResponse postToken(Map<String, String> form) throws Exception {
        HttpResponse<String> response = httpClient.send(
                HttpRequest.newBuilder(URI.create(properties.tokenEndpoint()))
                        .timeout(java.time.Duration.ofSeconds(15))
                        .header("Content-Type", "application/x-www-form-urlencoded")
                        .header("Accept", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(
                                form(form), StandardCharsets.UTF_8))
                        .build(),
                HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw new IOException(
                    "OIDC token endpoint returned HTTP " + response.statusCode()
                            + "; response body was not retained.");
        }
        JsonObject object;
        try {
            object = JsonParser.parseObject(response.body());
        } catch (RuntimeException ex) {
            throw new IOException("OIDC token response was malformed.", ex);
        }
        String accessToken = object.getString("access_token");
        if (accessToken == null || accessToken.isBlank()) {
            throw new IOException("OIDC token response did not contain an access token.");
        }
        String tokenType = object.getString("token_type");
        if (tokenType == null || !"Bearer".equalsIgnoreCase(tokenType)) {
            throw new IOException("OIDC token response did not contain a Bearer token type.");
        }
        long expiresIn = parseExpiresIn(object.get("expires_in"));
        if (expiresIn <= 0) {
            throw new IOException("OIDC token response expiry is invalid.");
        }
        return new TokenResponse(
                accessToken,
                object.getString("refresh_token"),
                object.getString("id_token"),
                expiresIn);
    }

    private long parseExpiresIn(Object value) throws IOException {
        try {
            if (value instanceof Number number) return number.longValue();
            if (value instanceof String text) return Long.parseLong(text);
        } catch (NumberFormatException ex) {
            throw new IOException("OIDC token response expiry is invalid.", ex);
        }
        throw new IOException("OIDC token response expiry is missing or invalid.");
    }

    private JwtClaims validateIdToken(String idToken, String expectedNonce)
            throws Exception {
        if (idToken == null || idToken.isBlank()) {
            throw new IOException("OIDC token response did not contain an ID token.");
        }
        String[] segments = idToken.split("\\.");
        if (segments.length != 3) throw new IOException("OIDC ID token format is invalid.");
        JsonObject header = JsonParser.parseObject(
                new String(Base64.getUrlDecoder().decode(pad(segments[0])),
                        StandardCharsets.UTF_8));
        JsonObject payload = JsonParser.parseObject(
                new String(Base64.getUrlDecoder().decode(pad(segments[1])),
                        StandardCharsets.UTF_8));

        String alg = header.getString("alg");
        if (!"RS256".equals(alg)) {
            throw new IOException("OIDC ID token uses an unsupported signature algorithm.");
        }
        verifySignature(idToken, segments, header);

        String issuer = payload.getString("iss");
        if (!properties.issuer().equals(issuer)) {
            throw new IOException("OIDC ID token issuer does not match configuration.");
        }
        Object audienceClaim = payload.get("aud");
        if (!audienceMatches(audienceClaim, properties.clientId())) {
            throw new IOException("OIDC ID token audience does not match the desktop client.");
        }
        if (audienceClaim instanceof List<?> audiences && audiences.size() > 1
                && !properties.clientId().equals(payload.getString("azp"))) {
            throw new IOException("OIDC ID token authorized party does not match the desktop client.");
        }
        String nonce = payload.getString("nonce");
        if (expectedNonce != null
                && (nonce == null || !nonce.equals(expectedNonce))) {
            throw new IOException("OIDC ID token nonce validation failed.");
        }
        String subject = payload.getString("sub");
        if (subject == null || subject.isBlank()) {
            throw new IOException("OIDC ID token subject is missing.");
        }
        long expiresAt;
        try {
            Object exp = payload.get("exp");
            expiresAt = exp instanceof Number number
                    ? number.longValue()
                    : Long.parseLong(payload.getString("exp"));
        } catch (Exception ex) {
            throw new IOException("OIDC ID token expiry is missing or invalid.", ex);
        }
        if (Instant.ofEpochSecond(expiresAt).isBefore(Instant.now())) {
            throw new IOException("OIDC ID token is expired.");
        }
        return new JwtClaims(subject, Instant.ofEpochSecond(expiresAt), payload);
    }

    private boolean audienceMatches(Object audienceClaim, String expectedAudience) {
        if (audienceClaim instanceof String audience) {
            return expectedAudience.equals(audience);
        }
        if (audienceClaim instanceof java.util.Collection<?> audiences) {
            return audiences.stream()
                    .anyMatch(value -> expectedAudience.equals(value));
        }
        return false;
    }

    private void verifySignature(String idToken, String[] segments,
                                 JsonObject header) throws Exception {
        HttpResponse<String> response = httpClient.send(
                HttpRequest.newBuilder(URI.create(properties.jwkSetEndpoint()))
                        .timeout(java.time.Duration.ofSeconds(10))
                        .header("Accept", "application/json")
                        .GET()
                        .build(),
                HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw new IOException("OIDC JWK Set endpoint returned HTTP "
                    + response.statusCode());
        }
        JsonObject jwks = JsonParser.parseObject(response.body());
        Object keyValue = jwks.get("keys");
        if (!(keyValue instanceof List<?> keys)) {
            throw new IOException("OIDC JWK Set keys list is missing.");
        }
        String kid = header.getString("kid");
        for (Object keyObject : keys) {
            if (!(keyObject instanceof JsonObject key)) continue;
            if (!"RSA".equals(key.getString("kty"))) continue;
            if (kid != null && key.getString("kid") != null
                    && !kid.equals(key.getString("kid"))) continue;
            RSAPublicKey publicKey = rsaPublicKey(
                    key.getString("n"), key.getString("e"));
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initVerify(publicKey);
            byte[] signed = (segments[0] + "." + segments[1])
                    .getBytes(StandardCharsets.US_ASCII);
            signature.update(signed);
            byte[] signatureBytes =
                    Base64.getUrlDecoder().decode(pad(segments[2]));
            if (signature.verify(signatureBytes)) return;
        }
        throw new IOException("OIDC ID token signature could not be verified.");
    }

    private RSAPublicKey rsaPublicKey(String modulus, String exponent)
            throws Exception {
        if (modulus == null || exponent == null) {
            throw new IOException("OIDC RSA JWK values are missing.");
        }
        BigInteger modulusValue = new BigInteger(1,
                Base64.getUrlDecoder().decode(pad(modulus)));
        BigInteger exponentValue = new BigInteger(1,
                Base64.getUrlDecoder().decode(pad(exponent)));
        RSAPublicKeySpec spec =
                new RSAPublicKeySpec(modulusValue, exponentValue);
        return (RSAPublicKey) KeyFactory.getInstance("RSA")
                .generatePublic(spec);
    }

    private Set<String> extractRoles(JsonObject root, String claimName) {
        Set<String> roles = new LinkedHashSet<>();
        Object claim = root.get(claimName);
        if (claim instanceof String role) {
            roles.add(role);
        } else if (claim instanceof List<?> values) {
            for (Object value : values) {
                if (value instanceof String role) roles.add(role);
            }
        }
        return roles;
    }

    private String randomUrlSafe(int byteLength) {
        byte[] bytes = new byte[byteLength];
        new SecureRandom().nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private String form(Map<String, String> parameters) {
        StringBuilder form = new StringBuilder();
        for (Map.Entry<String, String> entry : parameters.entrySet()) {
            if (form.length() > 0) form.append('&');
            form.append(URLEncoder.encode(entry.getKey(), StandardCharsets.UTF_8));
            form.append('=');
            form.append(URLEncoder.encode(
                    entry.getValue() == null ? "" : entry.getValue(),
                    StandardCharsets.UTF_8));
        }
        return form.toString();
    }

    private String pad(String value) {
        int remainder = value.length() % 4;
        return remainder == 0 ? value
                : value + "=".repeat(4 - remainder);
    }

    private static void openSystemBrowser(URI authorizationUri) {
        openSystemBrowser(
                authorizationUri,
                OidcAuthorizationClient::browseViaDesktop,
                OidcAuthorizationClient::browseViaWindowsShell);
    }

    static void openSystemBrowser(URI authorizationUri,
                                  BrowserLauncher desktopLauncher,
                                  BrowserLauncher fallbackLauncher) {
        if (authorizationUri == null
                || !"https".equalsIgnoreCase(authorizationUri.getScheme())) {
            throw new IllegalStateException(
                    "OIDC authorization URI must use HTTPS.");
        }
        LOG.info("Launching external browser for OIDC sign-in at "
                + authorizationUri.getAuthority() + authorizationUri.getPath());
        try {
            desktopLauncher.launch(authorizationUri);
            return;
        } catch (Exception primaryFailure) {
            LOG.warning(
                    "Desktop.browse failed (" + primaryFailure.getClass().getSimpleName()
                            + "); attempting fallback browser launch.");
            try {
                fallbackLauncher.launch(authorizationUri);
            } catch (Exception fallbackFailure) {
                LOG.warning(
                        "Fallback browser launch failed ("
                                + fallbackFailure.getClass().getSimpleName() + ").");
                throw new IllegalStateException(
                        "The system browser could not be opened.", fallbackFailure);
            }
        }
    }

    private static void browseViaDesktop(URI authorizationUri) throws Exception {
        if (!Desktop.isDesktopSupported()
                || !Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
            throw new IllegalStateException(
                    "This desktop environment cannot open the system browser.");
        }
        if (!GraphicsEnvironment.isHeadless() && !SwingUtilities.isEventDispatchThread()) {
            SwingUtilities.invokeAndWait(() -> {
                try {
                    Desktop.getDesktop().browse(authorizationUri);
                } catch (IOException ex) {
                    throw new java.io.UncheckedIOException(ex);
                }
            });
        } else {
            Desktop.getDesktop().browse(authorizationUri);
        }
    }

    private static void browseViaWindowsShell(URI authorizationUri) throws IOException {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (!os.contains("win")) {
            throw new IllegalStateException(
                    "No fallback browser launcher is available for OS: " + os);
        }
        new ProcessBuilder("rundll32.exe", "url.dll,FileProtocolHandler",
                authorizationUri.toString()).start();
    }

    private record TokenResponse(
            String accessToken,
            String refreshToken,
            String idToken,
            long expiresIn) {}

    private record JwtClaims(
            String subject,
            Instant expiresAt,
            JsonObject root) {}
}
