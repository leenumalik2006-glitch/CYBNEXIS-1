package com.cybnexis.service.auth;

import com.cybnexis.service.api.v1.error.CorrelationIdFilter;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.stereotype.Component;

@Component
public class LoggingSecurityAuditHook implements SecurityAuditHook {

    private static final Logger LOGGER = LoggerFactory.getLogger(LoggingSecurityAuditHook.class);

    @Override
    public void record(String outcome, HttpServletRequest request) {
        LOGGER.warn("Security decision={} method={} path={} correlationId={}",
                outcome, request.getMethod(), request.getRequestURI(),
                MDC.get(CorrelationIdFilter.MDC_KEY));
    }
}
