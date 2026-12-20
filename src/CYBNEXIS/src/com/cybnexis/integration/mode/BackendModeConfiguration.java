package com.cybnexis.integration.mode;

import java.io.IOException;
import java.io.InputStream;
import java.util.Locale;
import java.util.Properties;

public final class BackendModeConfiguration {

    private final BackendMode requestedMode;
    private final boolean valid;
    private final String validationMessage;

    private BackendModeConfiguration(BackendMode requestedMode, boolean valid,
                                     String validationMessage) {
        this.requestedMode = requestedMode;
        this.valid = valid;
        this.validationMessage = validationMessage;
    }

    public static BackendModeConfiguration load() {
        Properties properties = new Properties();
        String environmentMode = System.getenv("CYBNEXIS_BACKEND_MODE");
        try (InputStream input = BackendModeConfiguration.class
                .getClassLoader().getResourceAsStream("config.properties")) {
            if (input != null) properties.load(input);
        } catch (IOException ex) {
            if (environmentMode == null || environmentMode.isBlank()) {
                return invalid(
                        "Backend mode configuration could not be read. "
                                + "LEGACY mode is active with a warning; "
                                + "verify configuration before using CENTRAL.");
            }
        }

        String value = environmentMode;
        if (value == null || value.isBlank()) {
            value = properties.getProperty("backend.mode", "CENTRAL");
        }
        try {
            BackendMode mode = BackendMode.valueOf(
                    value.trim().toUpperCase(Locale.ROOT));
            return new BackendModeConfiguration(mode, true, null);
        } catch (IllegalArgumentException ex) {
            return invalid(
                    "Invalid backend mode configuration. LEGACY mode is active; "
                            + "CYBNEXIS_BACKEND_MODE must be LEGACY or CENTRAL.");
        }
    }

    public static BackendModeConfiguration invalid(String validationMessage) {
        if (validationMessage == null || validationMessage.isBlank()) {
            throw new IllegalArgumentException(
                    "Backend mode validation message is required.");
        }
        return new BackendModeConfiguration(
                BackendMode.LEGACY, false, validationMessage);
    }

    public static BackendModeConfiguration of(BackendMode requestedMode) {
        if (requestedMode == null) {
            throw new IllegalArgumentException("Backend mode is required.");
        }
        return new BackendModeConfiguration(requestedMode, true, null);
    }

    public BackendMode getRequestedMode() {
        return requestedMode;
    }

    public boolean isValid() {
        return valid;
    }

    public boolean isCentralOnly() {
        return valid && requestedMode == BackendMode.CENTRAL;
    }

    public String getValidationMessage() {
        return validationMessage;
    }
}
