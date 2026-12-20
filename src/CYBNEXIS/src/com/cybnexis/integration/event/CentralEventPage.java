package com.cybnexis.integration.event;

import com.cybnexis.integration.dto.CentralEventDto;

import java.util.List;

public record CentralEventPage(
        List<CentralEventDto> events,
        Long nextCursor) {}
