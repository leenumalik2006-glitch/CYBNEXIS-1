package com.cybnexis.service.organization;

import java.util.Objects;

public record OrganizationContext(String deploymentId, String correlationId) {

    public OrganizationContext {
        Objects.requireNonNull(deploymentId, "deploymentId");
        Objects.requireNonNull(correlationId, "correlationId");
    }
}
