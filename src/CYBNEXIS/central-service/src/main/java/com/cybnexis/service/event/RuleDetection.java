package com.cybnexis.service.event;

public record RuleDetection(
        String ruleCode,
        String severity,
        double rawScore,
        String matchedSignature,
        String description) {}
