package com.cybnexis.service.auth;

import java.util.Optional;

public enum CentralRole {
    PLATFORM_ADMIN,
    NETWORK_ADMIN,
    SECURITY_ANALYST,
    INCIDENT_RESPONDER,
    READ_ONLY_AUDITOR;

    public static Optional<CentralRole> fromAuthority(String authority) {
        if (authority == null || !authority.startsWith("ROLE_")) {
            return Optional.empty();
        }
        try {
            return Optional.of(valueOf(authority.substring("ROLE_".length())));
        } catch (IllegalArgumentException ex) {
            return Optional.empty();
        }
    }
}
