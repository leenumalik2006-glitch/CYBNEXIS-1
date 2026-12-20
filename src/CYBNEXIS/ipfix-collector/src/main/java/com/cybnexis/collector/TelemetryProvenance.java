package com.cybnexis.collector;

import java.util.Locale;

public enum TelemetryProvenance {
    REAL,
    SIMULATION,
    UNKNOWN;

    public static TelemetryProvenance parse(String value) {
        if (value == null || value.isBlank()) return UNKNOWN;
        try {
            return valueOf(value.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Telemetry provenance is invalid.", ex);
        }
    }

    public void requireVerifiedUdpSource() {
        if (this == REAL) {
            throw new IllegalArgumentException(
                    "REAL provenance is unavailable for UDP telemetry without "
                            + "authenticated exporter identity.");
        }
    }
}
