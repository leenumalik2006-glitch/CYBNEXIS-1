package com.cybnexis.collector.ipfix;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManagerFactory;
import java.io.FileInputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Enumeration;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class CentralIngestionClient {
    private static final Pattern ACCEPTED_COUNT =
            Pattern.compile("\"acceptedCount\"\\s*:\\s*(\\d+)");
    private static final Pattern DUPLICATE_COUNT =
            Pattern.compile("\"duplicateCount\"\\s*:\\s*(\\d+)");
    private static final Pattern REJECTED_COUNT =
            Pattern.compile("\"rejectedCount\"\\s*:\\s*(\\d+)");
    private static final System.Logger LOGGER =
            System.getLogger(CentralIngestionClient.class.getName());

    private final IpfixCollectorConfig config;
    private final HttpClient httpClient;
    private final String protocolPath;
    private static final Pattern BATCH_ID =
            Pattern.compile("\"batchId\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern CHECKSUM =
            Pattern.compile("\"checksum\"\\s*:\\s*\"([0-9a-fA-F]{64})\"");

    public CentralIngestionClient(IpfixCollectorConfig config) throws Exception {
        this(config, "/api/v1/collector/ipfix/batches");
    }

    public CentralIngestionClient(IpfixCollectorConfig config, String protocolPath)
            throws Exception {
        this.config = config;
        if (protocolPath == null || !protocolPath.matches(
                "/api/v1/collector/(ipfix|netflow-v9|syslog)/batches")) {
            throw new IllegalArgumentException("Unsupported collector protocol route.");
        }
        this.protocolPath = protocolPath;
        URI centralUri = URI.create(config.centralBaseUrl());
        String scheme = centralUri.getScheme();
        if (centralUri.getHost() == null || centralUri.getRawUserInfo() != null
                || scheme == null
                || !scheme.equalsIgnoreCase("https")) {
            throw new IllegalArgumentException(
                    "Central URL must use HTTPS and must not contain embedded credentials.");
        }
        SSLContext sslContext = createSslContext(config);
        SSLParameters sslParameters = new SSLParameters();
        sslParameters.setEndpointIdentificationAlgorithm("HTTPS");
        HttpClient.Builder builder = HttpClient.newBuilder()
                .connectTimeout(java.time.Duration.ofSeconds(5))
                .sslContext(sslContext)
                .sslParameters(sslParameters);
        this.httpClient = builder.build();
    }

    public boolean deliver(String json) throws Exception {
        return deliver(json, null, null);
    }

    public enum DeliveryStatus {
        SUCCESS,
        RETRYABLE_FAILURE,
        PERMANENT_FAILURE
    }

    public record DeliveryResult(DeliveryStatus status, int httpStatus) {}

    public boolean deliver(String json, String batchId, String checksum)
            throws Exception {
        return deliverWithResult(json, batchId, checksum).status()
                == DeliveryStatus.SUCCESS;
    }

    public DeliveryResult deliverWithResult(
            String json, String batchId, String checksum) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(
                        URI.create(config.centralBaseUrl()
                                + protocolPath))
                .timeout(java.time.Duration.ofSeconds(15))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .header("X-CYBNEXIS-Collector-ID", config.collectorId())
                .header("X-CYBNEXIS-Deployment-ID", config.deploymentId())
                .header("X-Correlation-ID", java.util.UUID.randomUUID().toString())
                .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8))
                .build();
        HttpResponse<String> response;
        try {
            response = httpClient.send(
                    request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        } catch (Exception ex) {
            Throwable rootCause = ex;
            while (rootCause.getCause() != null) {
                rootCause = rootCause.getCause();
            }
            LOGGER.log(System.Logger.Level.WARNING,
                    "Central collector endpoint delivery failed before a response "
                            + "({0}; root cause {1}).",
                    ex.getClass().getSimpleName(),
                    rootCause.getClass().getSimpleName());
            return new DeliveryResult(DeliveryStatus.RETRYABLE_FAILURE, -1);
        }
        int httpStatus = response.statusCode();
        boolean successful = httpStatus >= 200 && httpStatus < 300;
        if (successful) {
            successful = batchId == null
                    ? acknowledged(response.body())
                    : acknowledged(response.body(), batchId, checksum);
        }
        if (!successful) {
            LOGGER.log(System.Logger.Level.WARNING,
                    "Central collector endpoint did not acknowledge the batch "
                            + "(HTTP {0}).",
                    httpStatus);
        }
        if (successful) {
            return new DeliveryResult(DeliveryStatus.SUCCESS, httpStatus);
        }
        if (httpStatus == 408 || httpStatus == 429
                || httpStatus >= 500 || httpStatus == -1) {
            return new DeliveryResult(
                    DeliveryStatus.RETRYABLE_FAILURE, httpStatus);
        }
        return new DeliveryResult(
                DeliveryStatus.PERMANENT_FAILURE, httpStatus);
    }

    boolean acknowledged(String responseBody) {
        Integer accepted = count(ACCEPTED_COUNT, responseBody);
        Integer duplicates = count(DUPLICATE_COUNT, responseBody);
        Integer rejected = count(REJECTED_COUNT, responseBody);
        return accepted != null && duplicates != null && rejected != null
                && accepted + duplicates == 1 && rejected == 0;
    }

    boolean acknowledged(String responseBody, String batchId, String checksum) {
        if (!acknowledged(responseBody)) return false;
        if (batchId == null || checksum == null) return false;
        Matcher batchMatcher = BATCH_ID.matcher(responseBody);
        Matcher checksumMatcher = CHECKSUM.matcher(responseBody);
        return batchMatcher.find() && checksumMatcher.find()
                && batchId.equals(batchMatcher.group(1))
                && checksum.equalsIgnoreCase(checksumMatcher.group(1));
    }

    private Integer count(Pattern field, String json) {
        if (json == null) return null;
        Matcher matcher = field.matcher(json);
        if (!matcher.find()) return null;
        try {
            return Integer.valueOf(matcher.group(1));
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    private SSLContext createSslContext(IpfixCollectorConfig config) throws Exception {
        if (isBlank(config.tlsKeyStore())
                || isBlank(config.tlsKeyStorePassword())
                || isBlank(config.tlsTrustStore())
                || isBlank(config.tlsTrustStorePassword())) {
            throw new IllegalArgumentException(
                    "HTTPS delivery requires collector key-store and central trust-store "
                            + "paths and passwords.");
        }
        char[] keyPassword = config.tlsKeyStorePassword().toCharArray();
        KeyStore keyStore = loadStore(
                config.tlsKeyStore(), keyPassword, "collector key store");
        validateClientIdentity(keyStore, keyPassword);
        KeyManagerFactory keyFactory =
                KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        try {
            keyFactory.init(keyStore, keyPassword);
        } catch (Exception ex) {
            throw new IllegalArgumentException(
                    "Collector key store does not contain a usable client identity.");
        }

        char[] trustPassword = config.tlsTrustStorePassword().toCharArray();
        KeyStore trustStore = loadStore(
                config.tlsTrustStore(), trustPassword, "central trust store");
        validateTrustMaterial(trustStore);
        TrustManagerFactory trustFactory =
                TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trustFactory.init(trustStore);

        SSLContext context = SSLContext.getInstance("TLS");
        try {
            context.init(keyFactory.getKeyManagers(),
                    trustFactory.getTrustManagers(), null);
        } catch (Exception ex) {
            throw new IllegalArgumentException(
                    "Collector mutual TLS context could not be initialized.");
        }
        return context;
    }

    private KeyStore loadStore(String path, char[] password, String label) {
        try {
            KeyStore store = KeyStore.getInstance("PKCS12");
            try (FileInputStream input = new FileInputStream(path)) {
                store.load(input, password);
            }
            return store;
        } catch (IOException | java.security.GeneralSecurityException ex) {
            throw new IllegalArgumentException(
                    "Configured " + label + " is missing, unreadable, or invalid.");
        }
    }

    private void validateClientIdentity(KeyStore keyStore, char[] password) {
        try {
            Enumeration<String> aliases = keyStore.aliases();
            while (aliases.hasMoreElements()) {
                String alias = aliases.nextElement();
                if (!keyStore.isKeyEntry(alias)
                        || !(keyStore.getKey(alias, password) instanceof PrivateKey)) {
                    continue;
                }
                Certificate[] chain = keyStore.getCertificateChain(alias);
                if (chain == null || chain.length == 0) continue;
                for (Certificate certificate : chain) {
                    if (!(certificate instanceof X509Certificate x509)) {
                        throw new IllegalArgumentException(
                                "Collector client identity in the key store is invalid.");
                    }
                    x509.checkValidity();
                }
                return;
            }
        } catch (java.security.GeneralSecurityException ex) {
            throw new IllegalArgumentException(
                    "Collector client identity in the key store is invalid.");
        }
        throw new IllegalArgumentException(
                "Collector key store must contain a current X.509 client certificate "
                        + "and private key.");
    }

    private void validateTrustMaterial(KeyStore trustStore) {
        try {
            Enumeration<String> aliases = trustStore.aliases();
            while (aliases.hasMoreElements()) {
                Certificate certificate =
                        trustStore.getCertificate(aliases.nextElement());
                if (certificate instanceof X509Certificate x509) {
                    x509.checkValidity();
                    return;
                }
            }
        } catch (java.security.GeneralSecurityException ex) {
            throw new IllegalArgumentException(
                    "Central trust store contains an invalid, expired, or not-yet-valid "
                            + "certificate.");
        }
        throw new IllegalArgumentException(
                "Central trust store must contain at least one current X.509 certificate.");
    }

    private boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
