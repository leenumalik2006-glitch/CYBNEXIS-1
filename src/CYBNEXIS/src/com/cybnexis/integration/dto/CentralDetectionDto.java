package com.cybnexis.integration.dto;

import com.cybnexis.integration.json.JsonObject;

public record CentralDetectionDto(
        String ruleCode,
        String severity,
        Double score,
        String matchedSignature,
        String description,
        String detectedAt) {

    public static CentralDetectionDto from(JsonObject object) {
        Object score = object.get("score");
        return new CentralDetectionDto(
                object.getString("ruleCode"),
                object.getString("severity"),
                score instanceof Number number ? number.doubleValue() : null,
                object.getString("matchedSignature"),
                object.getString("description"),
                object.getString("detectedAt"));
    }
}
