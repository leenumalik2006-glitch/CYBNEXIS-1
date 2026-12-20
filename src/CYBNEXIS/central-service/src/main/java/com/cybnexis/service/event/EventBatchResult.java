package com.cybnexis.service.event;

import java.util.List;

public record EventBatchResult(
        List<EventAcceptance> accepted,
        List<EventRejection> rejected,
        int acceptedCount,
        int duplicateCount,
        int rejectedCount,
        boolean queueSaturated,
        String batchId,
        String checksum) {

    public EventBatchResult(
            List<EventAcceptance> accepted,
            List<EventRejection> rejected,
            int acceptedCount,
            int duplicateCount,
            int rejectedCount,
            boolean queueSaturated) {
        this(accepted, rejected, acceptedCount, duplicateCount,
                rejectedCount, queueSaturated, null, null);
    }
}
