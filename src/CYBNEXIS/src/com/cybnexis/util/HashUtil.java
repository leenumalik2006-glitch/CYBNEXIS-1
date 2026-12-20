package com.cybnexis.util;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.util.Base64;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * Password hashing and SHA-256 evidence-integrity utilities.
 */
public class HashUtil {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String PASSWORD_SCHEME = "pbkdf2-sha256";
    private static final int PASSWORD_ITERATIONS = 310_000;
    private static final int PASSWORD_KEY_BITS = 256;
    private static final int PASSWORD_SALT_BYTES = 16;

    private HashUtil() {}

    // ── SHA-256 ───────────────────────────────────────────────
    /**
     * Compute SHA-256 hash of the given string, returned as lowercase hex.
     */
    public static String sha256(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] bytes = md.digest(input.getBytes(StandardCharsets.UTF_8));
            return bytesToHex(bytes);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 not available", e);
        }
    }

    /**
     * Compute SHA-256 of a file's contents, returned as lowercase hex.
     * Used for evidence integrity verification.
     */
    public static String sha256File(File file) throws IOException {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            try (FileInputStream fis = new FileInputStream(file)) {
                byte[] buf = new byte[8192];
                int bytesRead;
                while ((bytesRead = fis.read(buf)) != -1) {
                    md.update(buf, 0, bytesRead);
                }
            }
            return bytesToHex(md.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 not available", e);
        }
    }

    /**
     * Compute SHA-256 of a byte array.
     */
    public static String sha256Bytes(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return bytesToHex(md.digest(data));
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 not available", e);
        }
    }

    // ── Salt generation ───────────────────────────────────────
    /**
     * Generate a random 16-byte salt as a 32-character hex string.
     */
    public static String generateSalt() {
        byte[] salt = new byte[PASSWORD_SALT_BYTES];
        RANDOM.nextBytes(salt);
        return bytesToHex(salt);
    }

    // ── Password hashing ──────────────────────────────────────
    /**
     * Hash a password using PBKDF2-HMAC-SHA-256 and encode its salt and parameters.
     */
    public static String hashPassword(String password, String salt) {
        if (password == null) throw new IllegalArgumentException("Password is required.");
        char[] chars = password.toCharArray();
        try {
            return hashPassword(chars, salt);
        } finally {
            java.util.Arrays.fill(chars, '\0');
        }
    }

    public static boolean verifyPassword(String password, String salt, String storedHash) {
        return password != null && verifyPassword(password.toCharArray(), salt, storedHash);
    }

    public static String hashPassword(char[] password, String saltHex) {
        if (password == null || password.length == 0) {
            throw new IllegalArgumentException("Password is required.");
        }
        byte[] salt = hexToBytes(saltHex);
        if (salt.length < PASSWORD_SALT_BYTES) {
            throw new IllegalArgumentException("Password salt must contain at least 16 bytes.");
        }
        byte[] derived = derivePasswordKey(password, salt, PASSWORD_ITERATIONS);
        try {
            return PASSWORD_SCHEME + "$" + PASSWORD_ITERATIONS + "$"
                    + Base64.getEncoder().withoutPadding().encodeToString(salt) + "$"
                    + Base64.getEncoder().withoutPadding().encodeToString(derived);
        } finally {
            java.util.Arrays.fill(derived, (byte) 0);
        }
    }

    public static String hashPassword(char[] password) {
        return hashPassword(password, generateSalt());
    }

    public static boolean verifyPassword(char[] password, String legacySalt, String storedHash) {
        if (password == null || storedHash == null) return false;
        if (storedHash.startsWith(PASSWORD_SCHEME + "$")) {
            return verifyPbkdf2(password, storedHash);
        }
        return false;
    }

    /**
     * Migration-only verification for a legacy SHA-256 password hash.
     * This is intentionally separate from normal password verification so a legacy
     * hash cannot authenticate as a permanent fallback. It must be followed by
     * a unique-password change and conversion to PBKDF2.
     */
    public static boolean verifyLegacyPasswordForMigration(
            char[] password, String legacySalt, String storedHash) {
        if (password == null || storedHash == null) return false;
        if (storedHash.startsWith(PASSWORD_SCHEME + "$")) return false;
        if (legacySalt == null || storedHash.length() != 64) return false;
        byte[] expected = storedHash.toLowerCase(java.util.Locale.ROOT)
                .getBytes(StandardCharsets.US_ASCII);
        byte[] actual = sha256(legacySalt + new String(password)).getBytes(StandardCharsets.US_ASCII);
        return MessageDigest.isEqual(expected, actual);
    }

    public static boolean needsPasswordUpgrade(String storedHash) {
        if (storedHash == null || !storedHash.startsWith(PASSWORD_SCHEME + "$")) return true;
        String[] parts = storedHash.split("\\$", -1);
        if (parts.length != 4) return true;
        try {
            return Integer.parseInt(parts[1]) < PASSWORD_ITERATIONS;
        } catch (NumberFormatException ex) {
            return true;
        }
    }

    public static boolean isPbkdf2Password(String storedHash) {
        return storedHash != null && storedHash.startsWith(PASSWORD_SCHEME + "$")
                && !needsPasswordUpgrade(storedHash);
    }

    public static boolean isPbkdf2Format(String storedHash) {
        return storedHash != null && storedHash.startsWith(PASSWORD_SCHEME + "$");
    }

    private static boolean verifyPbkdf2(char[] password, String encoded) {
        String[] parts = encoded.split("\\$", -1);
        if (parts.length != 4 || !PASSWORD_SCHEME.equals(parts[0])) return false;
        try {
            int iterations = Integer.parseInt(parts[1]);
            if (iterations < 10_000 || iterations > 1_000_000) return false;
            byte[] salt = Base64.getDecoder().decode(parts[2]);
            byte[] expected = Base64.getDecoder().decode(parts[3]);
            if (salt.length < PASSWORD_SALT_BYTES || expected.length != PASSWORD_KEY_BITS / 8) return false;
            byte[] actual = derivePasswordKey(password, salt, iterations);
            return MessageDigest.isEqual(expected, actual);
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

    private static byte[] derivePasswordKey(char[] password, byte[] salt, int iterations) {
        PBEKeySpec spec = new PBEKeySpec(password, salt, iterations, PASSWORD_KEY_BITS);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(spec).getEncoded();
        } catch (InvalidKeySpecException | NoSuchAlgorithmException ex) {
            throw new IllegalStateException("PBKDF2-HMAC-SHA-256 is unavailable.", ex);
        } finally {
            spec.clearPassword();
        }
    }

    private static byte[] hexToBytes(String hex) {
        if (hex == null || (hex.length() & 1) != 0) {
            throw new IllegalArgumentException("Invalid password salt.");
        }
        byte[] result = new byte[hex.length() / 2];
        for (int i = 0; i < result.length; i++) {
            int high = Character.digit(hex.charAt(i * 2), 16);
            int low = Character.digit(hex.charAt(i * 2 + 1), 16);
            if (high < 0 || low < 0) throw new IllegalArgumentException("Invalid password salt.");
            result[i] = (byte) ((high << 4) | low);
        }
        return result;
    }

    // ── Helpers ───────────────────────────────────────────────
    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) sb.append(String.format("%02x", b));
        return sb.toString();
    }
}
