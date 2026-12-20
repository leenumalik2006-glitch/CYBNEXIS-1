package com.cybnexis.service.api.v1.incident;

import jakarta.validation.constraints.Positive;

public record LinkIncidentAlertRequest(@Positive long alertId) {}
