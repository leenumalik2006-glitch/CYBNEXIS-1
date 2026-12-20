package com.cybnexis.integration.dto;

public record CentralSubjectIdentity(String subject) {

    public CentralSubjectIdentity {
        if (subject == null || subject.isBlank()) {
            throw new IllegalArgumentException("Central subject identity is required.");
        }
    }

    public static CentralSubjectIdentity fromNullable(String subject) {
        if (subject == null || subject.isBlank()) return null;
        return new CentralSubjectIdentity(subject.trim());
    }
}
