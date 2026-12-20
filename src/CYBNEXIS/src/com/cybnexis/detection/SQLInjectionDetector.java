package com.cybnexis.detection;

import com.cybnexis.dsa.CyberTrie;
import com.cybnexis.model.Detection;
import com.cybnexis.model.NetworkEvent;
import com.cybnexis.model.enums.Protocol;
import com.cybnexis.model.enums.Severity;

import java.util.List;

/**
 * Detects SQL injection signatures in HTTP request parameters.
 * Uses a custom Trie to store and match signatures.
 *
 * Signature matching may produce false positives and does not replace
 * secure application testing or a WAF.
 */
public class SQLInjectionDetector {

    private final CyberTrie trie = new CyberTrie();

    public SQLInjectionDetector() {
        loadSignatures();
    }

    private void loadSignatures() {
        // SQL keywords
        trie.insert("select");
        trie.insert("union");
        trie.insert("insert");
        trie.insert("update");
        trie.insert("delete");
        trie.insert("drop");
        trie.insert("create");
        trie.insert("alter");
        trie.insert("exec");
        trie.insert("execute");
        trie.insert("xp_");
        // Comment markers
        trie.insert("--");
        trie.insert("/*");
        trie.insert("*/");
        trie.insert("#");
        // Tautologies and boolean injection
        trie.insert("or 1=1");
        trie.insert("or '1'='1");
        trie.insert("' or '");
        trie.insert("1=1");
        trie.insert("and 1=1");
        trie.insert("and 1=0");
        // Timing attacks
        trie.insert("sleep(");
        trie.insert("benchmark(");
        trie.insert("waitfor delay");
        // Schema probing
        trie.insert("information_schema");
        trie.insert("sysobjects");
        trie.insert("syscolumns");
        // Quote and escape chars
        trie.insert("' --");
        trie.insert("';");
        trie.insert("\"--");
    }

    public Detection analyse(NetworkEvent event) {
        // Only inspect HTTP/HTTPS requests
        if (event.getProtocol() != Protocol.HTTP && event.getProtocol() != Protocol.HTTPS) return null;
        String detail = event.getRequestDetail();
        if (detail == null || detail.isEmpty()) return null;

        List<String> matches = trie.findAllMatches(detail);
        if (matches.isEmpty()) return null;

        Detection d = new Detection();
        d.setEventId(event.getId());
        d.setSourceIp(event.getSourceIp());
        d.setDetectorType(Detection.SQL_INJECTION);
        d.setMatchedSignature(String.join(", ", matches));
        d.setDescription(String.format(
            "Potential SQL injection pattern detected in HTTP request from %s. " +
            "Matched %d signature(s): [%s]. " +
            "Result requires analyst review — signature matching can produce false positives.",
            event.getSourceIp(), matches.size(), String.join(", ", matches)));
        d.setSeverity(matches.size() >= 3 ? Severity.HIGH : Severity.MEDIUM);
        d.setRawScore(Math.min(100, matches.size() * 20));
        return d;
    }

    public int getSignatureCount() { return trie.getSignatureCount(); }
}
