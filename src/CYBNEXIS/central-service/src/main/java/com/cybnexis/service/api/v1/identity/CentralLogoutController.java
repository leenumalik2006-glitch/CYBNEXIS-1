package com.cybnexis.service.api.v1.identity;

import com.cybnexis.service.auth.OidcSessionCutoffRepository;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;

@RestController
@RequestMapping("/api/v1/auth")
public class CentralLogoutController {

    private final OidcSessionCutoffRepository sessionCutoffs;

    public CentralLogoutController(OidcSessionCutoffRepository sessionCutoffs) {
        this.sessionCutoffs = sessionCutoffs;
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(Authentication authentication) {
        if (!(authentication instanceof JwtAuthenticationToken token)) {
            throw new AccessDeniedException("A validated bearer identity is required.");
        }
        Instant cutoff = Instant.now();
        Instant issuedAt = token.getToken().getIssuedAt();
        if (issuedAt != null && issuedAt.isAfter(cutoff)) cutoff = issuedAt;
        sessionCutoffs.recordCutoff(token.getToken().getSubject(), cutoff);
        return ResponseEntity.noContent().build();
    }
}
