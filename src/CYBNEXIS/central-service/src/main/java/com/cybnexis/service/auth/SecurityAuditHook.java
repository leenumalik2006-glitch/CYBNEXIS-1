package com.cybnexis.service.auth;

import jakarta.servlet.http.HttpServletRequest;

public interface SecurityAuditHook {

    void record(String outcome, HttpServletRequest request);
}
