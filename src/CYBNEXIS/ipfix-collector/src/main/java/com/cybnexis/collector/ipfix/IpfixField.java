package com.cybnexis.collector.ipfix;

public record IpfixField(int informationElementId, int length,
                         boolean enterprise, long enterpriseNumber) {}
