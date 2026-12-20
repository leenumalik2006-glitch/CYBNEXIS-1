package com.cybnexis.service.event;

public record EventAcceptance(
        String eventId,
        long eventRecordId,
        String outcome) {}
