package com.cybnexis.integration.auth;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

public record PkceChallenge(String verifier, String challenge) {

    private static final char[] ALPHABET =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~".toCharArray();

    public PkceChallenge {
        if (verifier == null || verifier.length() < 43 || verifier.length() > 128) {
            throw new IllegalArgumentException("Invalid PKCE verifier.");
        }
        if (challenge == null || challenge.isBlank()) {
            throw new IllegalArgumentException("Invalid PKCE challenge.");
        }
    }

    public static PkceChallenge generate() {
        SecureRandom random = new SecureRandom();
        StringBuilder verifier = new StringBuilder(64);
        for (int i = 0; i < 64; i++) {
            verifier.append(ALPHABET[random.nextInt(ALPHABET.length)]);
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(
                    verifier.toString().getBytes(StandardCharsets.US_ASCII));
            String challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
            return new PkceChallenge(verifier.toString(), challenge);
        } catch (java.security.NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is unavailable.", ex);
        }
    }

    public static boolean verify(String verifier, String challenge) {
        if (verifier == null || challenge == null) return false;
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(verifier.getBytes(StandardCharsets.US_ASCII));
            String expected = Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
            return expected.equals(challenge);
        } catch (Exception ex) {
            return false;
        }
    }
}
