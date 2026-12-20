package com.cybnexis.integration;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Locale;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

public final class WindowsRootTrustContext {

    private WindowsRootTrustContext() {
    }

    public static boolean isWindows() {
        return System.getProperty("os.name", "")
                .toLowerCase(Locale.ROOT).startsWith("windows");
    }

    public static SSLContext create() {
        try {
            KeyStore trustStore = KeyStore.getInstance("Windows-ROOT");
            trustStore.load(null);
            TrustManagerFactory trustManagerFactory = TrustManagerFactory
                    .getInstance(TrustManagerFactory.getDefaultAlgorithm());
            trustManagerFactory.init(trustStore);
            SSLContext sslContext = SSLContext.getInstance("TLS");
            sslContext.init(null, trustManagerFactory.getTrustManagers(), null);
            return sslContext;
        } catch (GeneralSecurityException | IOException ex) {
            throw new IllegalStateException(
                    "Windows trusted root certificates could not be loaded.", ex);
        }
    }
}
