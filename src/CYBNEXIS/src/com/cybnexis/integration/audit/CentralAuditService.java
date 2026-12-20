package com.cybnexis.integration.audit;

import com.cybnexis.integration.CentralApiClient;
import com.cybnexis.integration.CentralApiException;
import com.cybnexis.integration.CentralApiResponse;
import com.cybnexis.integration.dto.CentralAuditDto;
import com.cybnexis.integration.dto.CentralPageDto;
import com.cybnexis.integration.json.JsonObject;
import com.cybnexis.integration.json.JsonParser;

import java.util.function.Supplier;

public final class CentralAuditService {

    private final CentralApiClient apiClient;
    private final Supplier<String> accessTokenSupplier;

    public CentralAuditService(CentralApiClient apiClient,
                               Supplier<String> accessTokenSupplier) {
        if (apiClient == null) throw new IllegalArgumentException("API client is required.");
        this.apiClient = apiClient;
        this.accessTokenSupplier =
                accessTokenSupplier == null ? () -> null : accessTokenSupplier;
    }

    public CentralAuditPage list(Long beforeId, int limit)
            throws CentralApiException {
        if (limit < 1 || limit > 100) {
            throw new IllegalArgumentException("Audit page limit must be 1-100.");
        }
        StringBuilder path = new StringBuilder("/api/v1/audit-events?limit=")
                .append(limit);
        if (beforeId != null) {
            if (beforeId <= 0) throw new IllegalArgumentException("Invalid pagination cursor.");
            path.append("&before=").append(beforeId);
        }
        CentralApiResponse response = apiClient.send(
                "GET", path.toString(), null, accessToken());
        CentralPageDto<CentralAuditDto> page =
                CentralPageDto.auditEvents(parseObject(response));
        return new CentralAuditPage(page.items(), page.nextCursor());
    }

    private JsonObject parseObject(CentralApiResponse response)
            throws CentralApiException {
        try {
            return JsonParser.parseObject(response.body());
        } catch (RuntimeException ex) {
            throw new CentralApiException("MALFORMED_JSON",
                    "The central service returned malformed audit JSON.",
                    response.status(), ex);
        }
    }

    private String accessToken() {
        return accessTokenSupplier == null ? null : accessTokenSupplier.get();
    }
}
