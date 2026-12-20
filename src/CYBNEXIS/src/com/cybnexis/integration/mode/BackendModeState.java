package com.cybnexis.integration.mode;

public record BackendModeState(
        BackendMode requestedMode,
        BackendMode operationalMode,
        boolean operational,
        String statusLabel,
        String reason) {

    public static BackendModeState legacy() {
        return new BackendModeState(
                BackendMode.LEGACY,
                BackendMode.LEGACY,
                true,
                "LEGACY",
                "Legacy desktop database workflows are active.");
    }

    public static BackendModeState legacyWithWarning(String reason) {
        return new BackendModeState(
                BackendMode.LEGACY,
                BackendMode.LEGACY,
                true,
                "LEGACY - CONFIG WARNING",
                reason);
    }

    public static BackendModeState centralUnavailable(String reason) {
        return new BackendModeState(
                BackendMode.CENTRAL,
                BackendMode.CENTRAL,
                false,
                "CENTRAL - UNAVAILABLE",
                reason);
    }

    public static BackendModeState centralReady() {
        return new BackendModeState(
                BackendMode.CENTRAL,
                BackendMode.CENTRAL,
                true,
                "CENTRAL",
                "Central authenticated workflows are active.");
    }

    public boolean isLegacy() {
        return operational && operationalMode == BackendMode.LEGACY;
    }

    public boolean isCentralOperational() {
        return operational && operationalMode == BackendMode.CENTRAL;
    }
}
