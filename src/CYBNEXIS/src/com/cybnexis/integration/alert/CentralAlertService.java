package com.cybnexis.integration.alert;

import com.cybnexis.integration.CentralApiClient;
import com.cybnexis.integration.CentralApiException;
import com.cybnexis.integration.CentralApiResponse;
import com.cybnexis.integration.dto.CentralAlertDto;
import com.cybnexis.integration.dto.CentralPageDto;
import com.cybnexis.integration.json.JsonObject;
import com.cybnexis.integration.json.JsonParser;
import com.cybnexis.model.Alert;
import com.cybnexis.model.enums.AlertStatus;
import com.cybnexis.integration.CentralDomainAdapter;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.function.Supplier;

public final class CentralAlertService {

    private final CentralApiClient apiClient;
    private final Supplier<String> accessTokenSupplier;

    public CentralAlertService(CentralApiClient apiClient,
                               Supplier<String> accessTokenSupplier) {
        if (apiClient == null) throw new IllegalArgumentException("API client is required.");
        this.apiClient = apiClient;
        this.accessTokenSupplier =
                accessTokenSupplier == null ? () -> null : accessTokenSupplier;
    }

    public CentralAlertPage list(AlertStatus status, Long beforeId, int limit)
            throws CentralApiException {
        if (limit < 1 || limit > 100) {
            throw new IllegalArgumentException("Alert page limit must be 1-100.");
        }
        StringBuilder path = new StringBuilder("/api/v1/alerts?limit=")
                .append(limit);
        if (status != null) {
            path.append("&status=").append(
                    URLEncoder.encode(status.name(), StandardCharsets.UTF_8));
        }
        if (beforeId != null) {
            if (beforeId <= 0) throw new IllegalArgumentException("Invalid pagination cursor.");
            path.append("&before=").append(beforeId);
        }
        CentralApiResponse response = apiClient.send(
                "GET", path.toString(), null, accessToken());
        CentralPageDto<CentralAlertDto> page =
                CentralPageDto.alerts(parseObject(response));
        return new CentralAlertPage(page.items(), page.nextCursor());
    }

    public Alert get(long alertId) throws CentralApiException {
        return CentralDomainAdapter.toLegacyAlert(getDto(alertId));
    }

    public CentralAlertDto getDto(long alertId) throws CentralApiException {
        if (alertId <= 0) throw new IllegalArgumentException("Invalid alert ID.");
        CentralApiResponse response = apiClient.send(
                "GET", "/api/v1/alerts/" + alertId,
                null, accessToken());
        return CentralAlertDto.from(parseObject(response));
    }

    public Alert updateStatus(long alertId, AlertStatus status)
            throws CentralApiException {
        if (alertId <= 0) throw new IllegalArgumentException("Invalid alert ID.");
        if (status == null) throw new IllegalArgumentException("Alert status is required.");
        String body = "{\"status\":\"" + status.name() + "\"}";
        CentralApiResponse response = apiClient.send(
                "PATCH", "/api/v1/alerts/" + alertId + "/status",
                body, accessToken());
        return CentralDomainAdapter.toLegacyAlert(
                CentralAlertDto.from(parseObject(response)));
    }

    public com.cybnexis.model.Incident linkToIncident(long incidentId, long alertId)
            throws CentralApiException {
        if (incidentId <= 0) throw new IllegalArgumentException("Invalid incident ID.");
        if (alertId <= 0) throw new IllegalArgumentException("Invalid alert ID.");
        String body = "{\"alertId\":" + alertId + "}";
        CentralApiResponse response = apiClient.send(
                "POST", "/api/v1/incidents/" + incidentId + "/alerts",
                body, accessToken());
        com.cybnexis.integration.dto.CentralIncidentDto incident =
                com.cybnexis.integration.dto.CentralIncidentDto.from(
                        parseObject(response));
        return CentralDomainAdapter.toLegacyIncident(incident);
    }

    private JsonObject parseObject(CentralApiResponse response)
            throws CentralApiException {
        try {
            return JsonParser.parseObject(response.body());
        } catch (RuntimeException ex) {
            throw new CentralApiException("MALFORMED_JSON",
                    "The central service returned malformed alert JSON.",
                    response.status(), ex);
        }
    }

    private String accessToken() {
        return accessTokenSupplier == null ? null : accessTokenSupplier.get();
    }
}
