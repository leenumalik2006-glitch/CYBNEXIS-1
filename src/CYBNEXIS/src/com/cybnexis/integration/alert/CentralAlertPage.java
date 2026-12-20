package com.cybnexis.integration.alert;

import com.cybnexis.integration.dto.CentralAlertDto;

import java.util.List;

public record CentralAlertPage(
        List<CentralAlertDto> alerts,
        Long nextCursor) {}
