package com.cybnexis.service.config;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.env.EnvironmentPostProcessor;
import org.springframework.core.Ordered;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.Profiles;

import java.io.InputStream;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Enumeration;

public final class ProductionTlsEnvironmentPostProcessor
        implements EnvironmentPostProcessor, Ordered {
    private static final String TLS_KEY_STORE = "server.ssl.key-store";
    private static final String TLS_KEY_STORE_PASSWORD =
            "server.ssl.key-store-password";
    private static final String TLS_TRUST_STORE = "server.ssl.trust-store";
    private static final String TLS_TRUST_STORE_PASSWORD =
            "server.ssl.trust-store-password";

    @Override
    public void postProcessEnvironment(
            ConfigurableEnvironment environment, SpringApplication application) {
        if (!productionProfileSelected(environment)) return;

        if (!environment.getProperty("server.ssl.enabled", Boolean.class, false)) {
            throw invalid("server.ssl.enabled must be true.");
        }
        String clientAuth = environment.getProperty("server.ssl.client-auth", "");
        if (!"need".equalsIgnoreCase(clientAuth)) {
            throw invalid("server.ssl.client-auth must be 'need'.");
        }

        String keyStore = required(environment, TLS_KEY_STORE);
        String keyStorePassword = required(environment, TLS_KEY_STORE_PASSWORD);
        String trustStore = required(environment, TLS_TRUST_STORE);
        String trustStorePassword = required(environment, TLS_TRUST_STORE_PASSWORD);
        String keyStoreType = environment.getProperty(
                "server.ssl.key-store-type", "PKCS12");
        String trustStoreType = environment.getProperty(
                "server.ssl.trust-store-type", "PKCS12");

        validateKeyStore(keyStore, keyStoreType, keyStorePassword);
        validateTrustStore(trustStore, trustStoreType, trustStorePassword);
    }

    @Override
    public int getOrder() {
        return Ordered.LOWEST_PRECEDENCE;
    }

    private boolean productionProfileSelected(ConfigurableEnvironment environment) {
        for (String profile : environment.getActiveProfiles()) {
            if ("prod".equals(profile)) return true;
        }
        return environment.getActiveProfiles().length == 0
                && environment.acceptsProfiles(Profiles.of("prod"));
    }

    private String required(ConfigurableEnvironment environment, String property) {
        String value = environment.getProperty(property);
        if (value == null || value.isBlank()) {
            throw invalid(property + " is required.");
        }
        return value;
    }

    private void validateKeyStore(String location, String type, String password) {
        KeyStore keyStore = loadStore(location, type, password, TLS_KEY_STORE);
        try {
            boolean usableKey = false;
            Enumeration<String> aliases = keyStore.aliases();
            while (aliases.hasMoreElements()) {
                String alias = aliases.nextElement();
                if (!keyStore.isKeyEntry(alias)) continue;
                if (!(keyStore.getKey(alias, password.toCharArray())
                        instanceof PrivateKey)) {
                    continue;
                }
                Certificate[] chain = keyStore.getCertificateChain(alias);
                if (chain == null || chain.length == 0) continue;
                boolean validChain = true;
                for (Certificate certificate : chain) {
                    if (!(certificate instanceof X509Certificate x509)) {
                        validChain = false;
                        break;
                    }
                    x509.checkValidity();
                }
                if (!validChain) continue;
                usableKey = true;
                break;
            }
            if (!usableKey) {
                throw invalid(TLS_KEY_STORE
                        + " must contain a current X.509 server certificate and private key.");
            }
        } catch (Exception ex) {
            if (ex instanceof IllegalStateException stateException) {
                throw stateException;
            }
            throw invalid(TLS_KEY_STORE
                    + " does not contain a valid, current server identity.");
        }
    }

    private void validateTrustStore(String location, String type, String password) {
        KeyStore trustStore = loadStore(
                location, type, password, TLS_TRUST_STORE);
        try {
            boolean trustedCertificateFound = false;
            Enumeration<String> aliases = trustStore.aliases();
            while (aliases.hasMoreElements()) {
                Certificate certificate =
                        trustStore.getCertificate(aliases.nextElement());
                if (!(certificate instanceof X509Certificate x509)) continue;
                x509.checkValidity();
                trustedCertificateFound = true;
            }
            if (!trustedCertificateFound) {
                throw invalid(TLS_TRUST_STORE
                        + " must contain at least one current X.509 trust certificate.");
            }
        } catch (Exception ex) {
            if (ex instanceof IllegalStateException stateException) {
                throw stateException;
            }
            throw invalid(TLS_TRUST_STORE
                    + " does not contain valid, current X.509 trust material.");
        }
    }

    private KeyStore loadStore(
            String location, String type, String password, String property) {
        try {
            KeyStore store = KeyStore.getInstance(type);
            org.springframework.core.io.Resource resource =
                    new org.springframework.core.io.DefaultResourceLoader()
                            .getResource(location);
            try (InputStream input = resource.getInputStream()) {
                store.load(input, password.toCharArray());
            }
            return store;
        } catch (Exception ex) {
            throw invalid(property
                    + " could not be loaded. Check the configured store file, type, and password.");
        }
    }

    private IllegalStateException invalid(String reason) {
        return new IllegalStateException(
                "Production mutual TLS configuration is invalid: " + reason);
    }
}
