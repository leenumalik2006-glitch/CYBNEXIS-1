package com.cybnexis.service;

import com.cybnexis.model.User;

public final class RoleAuthorization {

    private RoleAuthorization() {}

    public static void requireAdministrator(User user) {
        if (user == null || !user.isActive() || !user.isAdmin()) {
            throw new SecurityException("An active administrator account is required.");
        }
    }
}
