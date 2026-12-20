package com.cybnexis.service.organization;

public final class OrganizationContextUnavailableException extends RuntimeException {

    public OrganizationContextUnavailableException() {
        super("A trusted organization context is unavailable for this operation.");
    }
}
