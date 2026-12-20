package com.cybnexis.service.auth;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.core.annotation.Order;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.HttpHeaders;

@Configuration
@EnableWebSecurity
@EnableMethodSecurity
public class SecurityConfiguration {

    @Bean
    @Order(2)
    SecurityFilterChain apiSecurityFilterChain(HttpSecurity http,
                                               ObjectMapper objectMapper,
                                               SecurityAuditHook auditHook,
                                               OidcProperties oidcProperties,
                                               ObjectProvider<JwtDecoder> jwtDecoder,
                                               ObjectProvider<JwtAuthenticationConverter> jwtConverter)
            throws Exception {
        SecurityErrorResponseWriter responseWriter =
                new SecurityErrorResponseWriter(objectMapper);
        AuthenticationEntryPoint authenticationEntryPoint = (request, response, exception) -> {
            auditHook.record("UNAUTHENTICATED", request);
            response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
            responseWriter.write(response, 401, "UNAUTHORIZED",
                    "Authentication is required to access this resource.");
        };
        AccessDeniedHandler accessDeniedHandler = (request, response, exception) -> {
            auditHook.record("FORBIDDEN", request);
            responseWriter.write(response, 403, "FORBIDDEN",
                    "The authenticated identity is not permitted to access this resource.");
        };

        http
                .csrf(csrf -> csrf.disable())
                .sessionManagement(session ->
                        session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .requestCache(requestCache -> requestCache.disable())
                .httpBasic(basic -> basic.disable())
                .formLogin(form -> form.disable())
                .logout(logout -> logout.disable())
                .x509(x509 -> x509
                        .subjectPrincipalRegex("CN=(.*?)(?:,|$)")
                        .userDetailsService(username ->
                                org.springframework.security.core.userdetails.User
                                        .withUsername(username)
                                        .password("")
                                        .authorities("COLLECTOR")
                                        .build()))
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint(authenticationEntryPoint)
                        .accessDeniedHandler(accessDeniedHandler))
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(HttpMethod.GET,
                                "/api/v1/health/live",
                                "/api/v1/health/ready").permitAll()
                        .requestMatchers(HttpMethod.GET, "/api/v1/me").authenticated()
                        .requestMatchers(HttpMethod.POST, "/api/v1/auth/logout").authenticated()
                        .requestMatchers("/api/v1/collector/**")
                        .hasAuthority("COLLECTOR")
                        .requestMatchers("/api/v1/events/**").authenticated()
                        .requestMatchers("/api/v1/alerts/**").authenticated()
                        .requestMatchers("/api/v1/incidents/**").authenticated()
                        .requestMatchers(HttpMethod.GET, "/api/v1/audit-events").authenticated()
                        .anyRequest().denyAll());

        if (oidcProperties.isEnabled()) {
            http.oauth2ResourceServer(resourceServer -> resourceServer
                    .authenticationEntryPoint(authenticationEntryPoint)
                    .accessDeniedHandler(accessDeniedHandler)
                    .jwt(jwt -> jwt
                            .decoder(jwtDecoder.getObject())
                            .jwtAuthenticationConverter(jwtConverter.getObject())));
        }

        return http.build();
    }
}
