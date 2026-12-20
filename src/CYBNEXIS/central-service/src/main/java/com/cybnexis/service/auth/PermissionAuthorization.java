package com.cybnexis.service.auth;

import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.stereotype.Component;

import java.util.Map;
import java.util.Set;

@Component("permissionAuthorization")
public class PermissionAuthorization {

    private static final Map<CentralRole, Set<CentralPermission>> PERMISSIONS = Map.of(
            CentralRole.PLATFORM_ADMIN, Set.of(CentralPermission.values()),
            CentralRole.NETWORK_ADMIN, Set.of(
                    CentralPermission.EVENT_READ,
                    CentralPermission.EVENT_WRITE,
                    CentralPermission.DETECTION_READ,
                    CentralPermission.ALERT_READ,
                    CentralPermission.ALERT_WRITE,
                    CentralPermission.NETWORK_CONFIG_WRITE
            ),
            CentralRole.SECURITY_ANALYST, Set.of(
                    CentralPermission.EVENT_READ,
                    CentralPermission.EVENT_WRITE,
                    CentralPermission.DETECTION_READ,
                    CentralPermission.ALERT_READ,
                    CentralPermission.ALERT_WRITE,
                    CentralPermission.INCIDENT_READ,
                    CentralPermission.INCIDENT_WRITE,
                    CentralPermission.EVIDENCE_READ,
                    CentralPermission.EVIDENCE_WRITE
            ),
            CentralRole.INCIDENT_RESPONDER, Set.of(
                    CentralPermission.ALERT_READ,
                    CentralPermission.ALERT_WRITE,
                    CentralPermission.INCIDENT_READ,
                    CentralPermission.INCIDENT_WRITE,
                    CentralPermission.EVIDENCE_READ,
                    CentralPermission.EVIDENCE_WRITE
            ),
            CentralRole.READ_ONLY_AUDITOR, Set.of(
                    CentralPermission.EVENT_READ,
                    CentralPermission.DETECTION_READ,
                    CentralPermission.ALERT_READ,
                    CentralPermission.INCIDENT_READ,
                    CentralPermission.EVIDENCE_READ,
                    CentralPermission.AUDIT_READ
            )
    );

    public boolean has(Authentication authentication, CentralPermission permission) {
        if (authentication == null || permission == null
                || !authentication.isAuthenticated()
                || authentication instanceof AnonymousAuthenticationToken) {
            return false;
        }
        return authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .map(CentralRole::fromAuthority)
                .flatMap(java.util.Optional::stream)
                .anyMatch(role -> PERMISSIONS.get(role).contains(permission));
    }
}
