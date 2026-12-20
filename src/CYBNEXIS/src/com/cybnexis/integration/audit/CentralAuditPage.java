package com.cybnexis.integration.audit;

import com.cybnexis.integration.dto.CentralAuditDto;

import java.util.List;

public record CentralAuditPage(
        List<CentralAuditDto> records,
        Long nextCursor) {}
