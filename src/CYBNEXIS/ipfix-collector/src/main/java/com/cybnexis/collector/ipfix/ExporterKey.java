package com.cybnexis.collector.ipfix;

import java.util.Objects;

public record ExporterKey(String sourceAddress, long observationDomainId) {
    public ExporterKey {
        Objects.requireNonNull(sourceAddress);
    }
}
