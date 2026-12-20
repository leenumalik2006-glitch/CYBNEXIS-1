package com.cybnexis.service.api.v1.identity;

import com.cybnexis.service.auth.CentralRole;

import java.util.List;

public record CurrentIdentityResponse(String subject, List<CentralRole> roles) {

    public CurrentIdentityResponse {
        roles = List.copyOf(roles);
    }
}
