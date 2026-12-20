package com.cybnexis.collector.netflowv9;

import java.time.Instant;
import java.util.List;

public record NetflowV9Template(
        int templateId,
        List<NetflowV9Field> fields,
        Instant receivedAt) {
    public NetflowV9Template {
        fields = List.copyOf(fields);
    }
}
