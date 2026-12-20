package com.cybnexis.service.auth;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

@Configuration
@ConditionalOnProperty(prefix = "cybnexis.security.oidc", name = "enabled", havingValue = "true")
public class OidcAuthenticationConfiguration {

    @Bean
    JwtDecoder centralJwtDecoder(OidcProperties properties,
                                 OidcSessionCutoffRepository sessionCutoffs) {
        NimbusJwtDecoder decoder = NimbusJwtDecoder
                .withJwkSetUri(properties.getJwkSetUri())
                .build();
        decoder.setJwtValidator(OidcTokenValidators.forIssuerAndAudience(
                properties.getIssuerUri(), properties.getAudience(), sessionCutoffs));
        return decoder;
    }

    @Bean
    JwtAuthenticationConverter centralJwtAuthenticationConverter(OidcProperties properties) {
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(jwt -> mapRoles(
                jwt.getClaim(properties.getRoleClaim())));
        return converter;
    }

    private Collection<GrantedAuthority> mapRoles(Object claim) {
        Collection<?> values;
        if (claim instanceof String value) {
            values = List.of(value);
        } else if (claim instanceof Collection<?> collection) {
            values = collection;
        } else {
            return List.of();
        }

        Set<GrantedAuthority> authorities = new LinkedHashSet<>();
        for (Object value : values) {
            if (value instanceof String roleName) {
                try {
                    CentralRole role = CentralRole.valueOf(roleName);
                    authorities.add(new SimpleGrantedAuthority("ROLE_" + role.name()));
                } catch (IllegalArgumentException ignored) {
                    // Unknown provider groups grant no CYBNEXIS authority.
                }
            }
        }
        return List.copyOf(authorities);
    }
}
