package com.cybnexis.integration.incident;

import com.cybnexis.integration.dto.CentralIncidentDto;

import java.util.List;

public record CentralIncidentPage(
        List<CentralIncidentDto> incidents,
        Long nextCursor) {}
