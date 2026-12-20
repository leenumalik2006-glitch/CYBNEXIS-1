package com.cybnexis.service.organization;

import java.util.regex.Pattern;

public record DeploymentIdentity(String id) {

    private static final Pattern VALID_ID = Pattern.compile("[A-Za-z0-9._-]{1,64}");

    public DeploymentIdentity {
        if (id == null || !VALID_ID.matcher(id).matches()) {
            throw new IllegalArgumentException("The configured deployment identity is invalid.");
        }
    }
}
