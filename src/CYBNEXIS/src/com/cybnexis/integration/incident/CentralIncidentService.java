package com.cybnexis.integration.incident;

import com.cybnexis.integration.CentralApiClient;
import com.cybnexis.integration.CentralApiException;
import com.cybnexis.integration.CentralApiResponse;
import com.cybnexis.integration.CentralDomainAdapter;
import com.cybnexis.integration.dto.CentralIncidentDto;
import com.cybnexis.integration.dto.CentralPageDto;
import com.cybnexis.integration.json.JsonObject;
import com.cybnexis.integration.json.JsonParser;
import com.cybnexis.model.Incident;
import com.cybnexis.model.enums.IncidentStatus;
import com.cybnexis.model.enums.Severity;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.function.Supplier;

public final class CentralIncidentService {

    private final CentralApiClient apiClient;
    private final Supplier<String> accessTokenSupplier;

    public CentralIncidentService(CentralApiClient apiClient,
                                  Supplier<String> accessTokenSupplier) {
        if (apiClient == null) throw new IllegalArgumentException("API client is required.");
        this.apiClient = apiClient;
        this.accessTokenSupplier =
                accessTokenSupplier == null ? () -> null : accessTokenSupplier;
    }

    public CentralIncidentPage list(IncidentStatus status,
                                    Long beforeId,
                                    int limit)
            throws CentralApiException {
        if (limit < 1 || limit > 100) {
            throw new IllegalArgumentException("Incident page limit must be 1-100.");
        }
        StringBuilder path = new StringBuilder("/api/v1/incidents?limit=")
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
        JsonObject object = parseObject(response);
        CentralPageDto<CentralIncidentDto> page =
                CentralPageDto.incidents(object);
        return new CentralIncidentPage(page.items(), page.nextCursor());
    }

    public Incident get(long incidentId) throws CentralApiException {
        return CentralDomainAdapter.toLegacyIncident(getDto(incidentId));
    }

    public CentralIncidentDto getDto(long incidentId) throws CentralApiException {
        if (incidentId <= 0) throw new IllegalArgumentException("Invalid incident ID.");
        CentralApiResponse response = apiClient.send(
                "GET", "/api/v1/incidents/" + incidentId,
                null, accessToken());
        JsonObject object = parseObject(response);
        return CentralIncidentDto.from(object);
    }

    public Incident create(String title, String description,
                           Severity severity)
            throws CentralApiException {
        if (title == null || title.isBlank()
                || title.trim().length() > 255) {
            throw new IllegalArgumentException("A valid incident title is required.");
        }
        if (description != null && description.length() > 4000) {
            throw new IllegalArgumentException("Incident description is too long.");
        }
        if (severity == null) {
            throw new IllegalArgumentException("Incident severity is required.");
        }
        String body = "{\"title\":\"" + JsonText.escape(title.trim())
                + "\",\"description\":"
                + JsonText.value(description)
                + ",\"severity\":\"" + severity.name() + "\"}";
        CentralApiResponse response = apiClient.send(
                "POST", "/api/v1/incidents", body, accessToken());
        JsonObject object = parseObject(response);
        return CentralDomainAdapter.toLegacyIncident(
                CentralIncidentDto.from(object));
    }

    public Incident updateStatus(long incidentId,
                                 IncidentStatus status,
                                 String resolutionNotes)
            throws CentralApiException {
        if (incidentId <= 0) throw new IllegalArgumentException("Invalid incident ID.");
        if (status == null) throw new IllegalArgumentException("Incident status is required.");
        if ((status == IncidentStatus.RESOLVED || status == IncidentStatus.CLOSED)
                && (resolutionNotes == null || resolutionNotes.isBlank())) {
            throw new IllegalArgumentException(
                    "Resolution or closure notes are required.");
        }
        if (resolutionNotes != null && resolutionNotes.length() > 4000) {
            throw new IllegalArgumentException("Resolution notes are too long.");
        }
        String body = "{\"status\":\"" + status.name()
                + "\",\"resolutionNotes\":"
                + JsonText.value(resolutionNotes)
                + "}";
        CentralApiResponse response = apiClient.send(
                "PATCH", "/api/v1/incidents/" + incidentId + "/status",
                body, accessToken());
        JsonObject object = parseObject(response);
        return CentralDomainAdapter.toLegacyIncident(
                CentralIncidentDto.from(object));
    }

    public Incident linkAlert(long incidentId, long alertId)
            throws CentralApiException {
        if (incidentId <= 0) throw new IllegalArgumentException("Invalid incident ID.");
        if (alertId <= 0) throw new IllegalArgumentException("Invalid alert ID.");
        String body = "{\"alertId\":" + alertId + "}";
        CentralApiResponse response = apiClient.send(
                "POST", "/api/v1/incidents/" + incidentId + "/alerts",
                body, accessToken());
        JsonObject object = parseObject(response);
        return CentralDomainAdapter.toLegacyIncident(
                CentralIncidentDto.from(object));
    }

    private JsonObject parseObject(CentralApiResponse response)
            throws CentralApiException {
        try {
            return JsonParser.parseObject(response.body());
        } catch (RuntimeException ex) {
            throw new CentralApiException("MALFORMED_JSON",
                    "The central service returned malformed incident JSON.",
                    response.status(), ex);
        }
    }

    private String accessToken() {
        return accessTokenSupplier == null ? null : accessTokenSupplier.get();
    }

    private static final class JsonText {
        private JsonText() {}

        private static String value(String text) {
            return text == null ? "null" : "\"" + escape(text) + "\"";
        }

        private static String escape(String text) {
            StringBuilder escaped = new StringBuilder();
            for (int i = 0; i < text.length(); i++) {
                char character = text.charAt(i);
                switch (character) {
                    case '"' -> escaped.append("\\\"");
                    case '\\' -> escaped.append("\\\\");
                    case '\b' -> escaped.append("\\b");
                    case '\f' -> escaped.append("\\f");
                    case '\n' -> escaped.append("\\n");
                    case '\r' -> escaped.append("\\r");
                    case '\t' -> escaped.append("\\t");
                    default -> {
                        if (character < 0x20) {
                            escaped.append(String.format("\\u%04x", (int) character));
                        } else {
                            escaped.append(character);
                        }
                    }
                }
            }
            return escaped.toString();
        }
    }
}
