package com.cybnexis.integration.auth;

import com.cybnexis.model.enums.Role;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

public final class DesktopCentralRoleMapper {

    private DesktopCentralRoleMapper() {}

    public static Set<String> mapCentralRoles(Set<String> centralRoles) {
        Set<String> mapped = new LinkedHashSet<>();
        if (centralRoles == null) return Collections.unmodifiableSet(mapped);
        for (String role : centralRoles) {
            if ("PLATFORM_ADMIN".equals(role) || "NETWORK_ADMIN".equals(role)) {
                mapped.add(Role.ADMIN.name());
            } else if ("SECURITY_ANALYST".equals(role)
                    || "INCIDENT_RESPONDER".equals(role)
                    || "READ_ONLY_AUDITOR".equals(role)) {
                mapped.add(Role.ANALYST.name());
            }
        }
        return Collections.unmodifiableSet(mapped);
    }

    public static boolean canUseDesktopAdmin(Set<String> centralRoles) {
        return centralRoles != null
                && (centralRoles.contains("PLATFORM_ADMIN")
                || centralRoles.contains("NETWORK_ADMIN"));
    }
}
