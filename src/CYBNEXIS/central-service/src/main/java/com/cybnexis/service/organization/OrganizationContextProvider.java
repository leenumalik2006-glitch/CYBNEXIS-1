package com.cybnexis.service.organization;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

@Component
public class OrganizationContextProvider {

    public static final String REQUEST_ATTRIBUTE =
            OrganizationContextProvider.class.getName() + ".organizationContext";

    public OrganizationContext requireCurrent() {
        RequestAttributes attributes = RequestContextHolder.getRequestAttributes();
        if (!(attributes instanceof ServletRequestAttributes servletAttributes)) {
            throw new OrganizationContextUnavailableException();
        }
        HttpServletRequest request = servletAttributes.getRequest();
        Object value = request.getAttribute(REQUEST_ATTRIBUTE);
        if (value instanceof OrganizationContext context) {
            return context;
        }
        throw new OrganizationContextUnavailableException();
    }
}
