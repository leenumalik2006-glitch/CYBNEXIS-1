package com.cybnexis.collector.ipfix;

import java.time.Instant;
import java.util.List;

public record IpfixTemplate(int templateId, List<IpfixField> fields,
                            Instant receivedAt, boolean optionsTemplate) {
    public IpfixTemplate {
        fields = List.copyOf(fields);
    }
}
