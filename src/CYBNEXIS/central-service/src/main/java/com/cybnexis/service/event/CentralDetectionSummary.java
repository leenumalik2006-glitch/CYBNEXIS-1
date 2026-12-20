package com.cybnexis.service.event;

import java.time.Instant;

public record CentralDetectionSummary(
        String ruleCode,
        String severity,
        Double score,
        String matchedSignature,
        String description,
        Instant detectedAt) {}
