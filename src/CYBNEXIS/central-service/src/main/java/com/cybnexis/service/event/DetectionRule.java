package com.cybnexis.service.event;

import java.util.List;

public interface DetectionRule {
    List<RuleDetection> evaluate(CentralEvent event);

    default List<RuleDetection> evaluate(
            CentralEvent event, EventInspectionPayload payload) {
        return evaluate(event);
    }
}
