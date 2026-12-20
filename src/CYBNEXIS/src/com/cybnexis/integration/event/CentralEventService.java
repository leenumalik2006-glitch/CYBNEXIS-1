package com.cybnexis.integration.event;

import com.cybnexis.integration.CentralApiClient;
import com.cybnexis.integration.CentralApiException;
import com.cybnexis.integration.CentralApiResponse;
import com.cybnexis.integration.dto.CentralEventDto;
import com.cybnexis.integration.dto.CentralPageDto;
import com.cybnexis.integration.json.JsonObject;
import com.cybnexis.integration.json.JsonParser;

import java.util.function.Supplier;

public final class CentralEventService {

    private final CentralApiClient apiClient;
    private final Supplier<String> accessTokenSupplier;

    public CentralEventService(CentralApiClient apiClient,
                               Supplier<String> accessTokenSupplier) {
        if (apiClient == null) throw new IllegalArgumentException("API client is required.");
        this.apiClient = apiClient;
        this.accessTokenSupplier =
                accessTokenSupplier == null ? () -> null : accessTokenSupplier;
    }

    public CentralEventPage list(Long beforeId, int limit)
            throws CentralApiException {
        if (limit < 1 || limit > 100) {
            throw new IllegalArgumentException("Event page limit must be 1-100.");
        }
        StringBuilder path = new StringBuilder("/api/v1/events?limit=").append(limit);
        if (beforeId != null) {
            if (beforeId <= 0) throw new IllegalArgumentException("Invalid pagination cursor.");
            path.append("&before=").append(beforeId);
        }
        CentralApiResponse response = apiClient.send(
                "GET", path.toString(), null, accessToken());
        CentralPageDto<CentralEventDto> page =
                CentralPageDto.events(parseObject(response));
        return new CentralEventPage(page.items(), page.nextCursor());
    }

    public CentralEventDto get(long eventId) throws CentralApiException {
        if (eventId <= 0) throw new IllegalArgumentException("Invalid event ID.");
        CentralApiResponse response = apiClient.send(
                "GET", "/api/v1/events/" + eventId,
                null, accessToken());
        return CentralEventDto.from(parseObject(response));
    }

    private JsonObject parseObject(CentralApiResponse response)
            throws CentralApiException {
        try {
            return JsonParser.parseObject(response.body());
        } catch (RuntimeException ex) {
            throw new CentralApiException("MALFORMED_JSON",
                    "The central service returned malformed event JSON.",
                    response.status(), ex);
        }
    }

    private String accessToken() {
        return accessTokenSupplier == null ? null : accessTokenSupplier.get();
    }
}
