package com.cybnexis.service.api.v1.identity;

import com.cybnexis.service.auth.CentralRole;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/v1")
public class CurrentIdentityController {

    @GetMapping("/me")
    public CurrentIdentityResponse currentIdentity(Authentication authentication) {
        if (!(authentication instanceof JwtAuthenticationToken token)) {
            throw new AccessDeniedException("A validated bearer identity is required.");
        }
        List<CentralRole> roles = token.getAuthorities().stream()
                .map(authority -> CentralRole.fromAuthority(authority.getAuthority()))
                .flatMap(java.util.Optional::stream)
                .distinct()
                .sorted()
                .toList();
        return new CurrentIdentityResponse(token.getToken().getSubject(), roles);
    }
}
