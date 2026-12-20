package com.cybnexis.integration.dto;

public enum CentralProvenance {
    SIMULATION,
    REAL,
    UNKNOWN;

    public String tableLabel() {
        return switch (this) {
            case REAL -> "REAL (UNVERIFIED)";
            case SIMULATION -> "SIMULATION";
            case UNKNOWN -> "UNKNOWN";
        };
    }

    public String displayLabel() {
        return switch (this) {
            case REAL -> "REAL (legacy value; source verification not established)";
            case SIMULATION -> "SIMULATION (test or generated source)";
            case UNKNOWN -> "UNKNOWN (source not verified)";
        };
    }

    public static CentralProvenance from(String value) {
        if (value == null) {
            return UNKNOWN;
        }
        try {
            return valueOf(value.trim().toUpperCase(java.util.Locale.ROOT));
        } catch (IllegalArgumentException ex) {
            return UNKNOWN;
        }
    }
}
