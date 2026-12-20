package com.cybnexis.service.event;

import java.time.Instant;

public record DetectionResult(
        long id,
        long eventId,
        String ruleCode,
        String severity,
        double rawScore,
        String matchedSignature,
        String description,
        Instant detectedAt) {}
