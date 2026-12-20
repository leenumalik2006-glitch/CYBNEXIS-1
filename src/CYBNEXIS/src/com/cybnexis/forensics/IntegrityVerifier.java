package com.cybnexis.forensics;

import com.cybnexis.model.Evidence;
import com.cybnexis.util.HashUtil;

import java.io.File;
import java.io.IOException;

/**
 * Verifies SHA-256 integrity of collected evidence files.
 * Note: SHA-256 confirms file integrity only; it does not prove
 * authenticity or legal admissibility.
 */
public class IntegrityVerifier {

    public enum VerificationResult {
        PASS, FAIL_HASH_MISMATCH, FAIL_FILE_NOT_FOUND, FAIL_NO_HASH_STORED
    }

    public boolean verify(Evidence evidence) {
        return verifyDetailed(evidence) == VerificationResult.PASS;
    }

    public VerificationResult verifyDetailed(Evidence evidence) {
        if (evidence == null) return VerificationResult.FAIL_FILE_NOT_FOUND;
        if (evidence.getSha256Hash() == null || evidence.getSha256Hash().isBlank())
            return VerificationResult.FAIL_NO_HASH_STORED;

        if (evidence.getFilePath() == null) return VerificationResult.FAIL_FILE_NOT_FOUND;

        File file = new File(evidence.getFilePath());
        if (!file.exists() || !file.isFile()) return VerificationResult.FAIL_FILE_NOT_FOUND;

        try {
            String computed = HashUtil.sha256File(file);
            return computed.equalsIgnoreCase(evidence.getSha256Hash())
                   ? VerificationResult.PASS
                   : VerificationResult.FAIL_HASH_MISMATCH;
        } catch (IOException e) {
            return VerificationResult.FAIL_FILE_NOT_FOUND;
        }
    }

    public String getResultMessage(VerificationResult result) {
        switch (result) {
            case PASS:                 return "PASS — Integrity verified; file matches the stored SHA-256 hash.";
            case FAIL_HASH_MISMATCH:   return "FAIL — Integrity check failed; the file has changed since collection.";
            case FAIL_FILE_NOT_FOUND:  return "FAIL — Evidence file not found.";
            case FAIL_NO_HASH_STORED:  return "FAIL — No hash is stored for this evidence record.";
            default:                   return "Unknown verification state.";
        }
    }
}
