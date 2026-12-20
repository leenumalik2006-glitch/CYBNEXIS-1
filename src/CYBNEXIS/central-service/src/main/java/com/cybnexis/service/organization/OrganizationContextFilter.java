package com.cybnexis.service.organization;

import com.cybnexis.service.api.v1.error.CorrelationIdFilter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.MDC;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.UUID;

@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 1)
public class OrganizationContextFilter extends OncePerRequestFilter {

    private final DeploymentIdentity deploymentIdentity;

    public OrganizationContextFilter(DeploymentIdentity deploymentIdentity) {
        this.deploymentIdentity = deploymentIdentity;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain)
            throws ServletException, IOException {
        String correlationId = MDC.get(CorrelationIdFilter.MDC_KEY);
        if (correlationId == null || correlationId.isBlank()) {
            correlationId = UUID.randomUUID().toString();
        }

        OrganizationContext context =
                new OrganizationContext(deploymentIdentity.id(), correlationId);
        request.setAttribute(OrganizationContextProvider.REQUEST_ATTRIBUTE, context);
        try {
            filterChain.doFilter(request, response);
        } finally {
            request.removeAttribute(OrganizationContextProvider.REQUEST_ATTRIBUTE);
        }
    }
}
