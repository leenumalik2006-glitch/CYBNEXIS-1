package com.cybnexis.detection;

import com.cybnexis.model.Detection;
import com.cybnexis.model.NetworkEvent;
import com.cybnexis.model.enums.Severity;

import java.util.HashMap;
import java.util.HashSet;

/**
 * Detects unauthorized access and traffic anomalies by evaluating events
 * against configured access rules.
 *
 * Rules:
 *  - Restricted ports (e.g. 3306 DB) accessible from outside trusted subnet
 *  - Unexpected protocols to restricted destinations
 *  - Access to internal management interfaces
 */
public class AccessPolicyDetector {

    // Ports that should only be accessed from internal trusted networks
    private static final HashSet<Integer> RESTRICTED_PORTS = new HashSet<>();
    static {
        // DB, management, monitoring ports
        RESTRICTED_PORTS.add(3306);  // MySQL
        RESTRICTED_PORTS.add(5432);  // PostgreSQL
        RESTRICTED_PORTS.add(27017); // MongoDB
        RESTRICTED_PORTS.add(6379);  // Redis
        RESTRICTED_PORTS.add(8080);  // Admin panel
        RESTRICTED_PORTS.add(9200);  // Elasticsearch
        RESTRICTED_PORTS.add(2375);  // Docker daemon
        RESTRICTED_PORTS.add(23);    // Telnet
        RESTRICTED_PORTS.add(161);   // SNMP
        RESTRICTED_PORTS.add(389);   // LDAP

    }

    // Additional custom rules: HashMap<"port:protocol", ruleDescription>
    private final HashMap<String, String> customRules = new HashMap<>();

    public AccessPolicyDetector() {
        customRules.put("22:UDP", "SSH must use TCP, not UDP");
        customRules.put("443:HTTP", "HTTPS destination should not use plain HTTP protocol");
    }

    public Detection analyse(NetworkEvent event) {
        String src     = event.getSourceIp();
        int    dstPort = event.getDestPort();

        boolean fromTrusted = isTrusted(src);

        // Rule 1: external access to restricted port
        if (!fromTrusted && RESTRICTED_PORTS.contains(dstPort)) {
            Detection d = new Detection();
            d.setEventId(event.getId());
            d.setSourceIp(src);
            d.setDetectorType(Detection.ACCESS_POLICY);
            d.setMatchedSignature("RESTRICTED_PORT=" + dstPort);
            d.setDescription(String.format(
                "Policy violation: external IP %s attempted to access restricted port %d. " +
                "This port should only be accessible from trusted networks.",
                src, dstPort));
            d.setSeverity(dstPort == 3306 || dstPort == 5432 || dstPort == 27017
                          ? Severity.HIGH : Severity.MEDIUM);
            d.setRawScore(60);
            return d;
        }

        // Rule 2: custom protocol/port violations
        if (event.getProtocol() != null) {
            String key = dstPort + ":" + event.getProtocol().name();
            String rule = customRules.get(key);
            if (rule != null) {
                Detection d = new Detection();
                d.setEventId(event.getId());
                d.setSourceIp(src);
                d.setDetectorType(Detection.ACCESS_POLICY);
                d.setMatchedSignature("PROTOCOL_VIOLATION=" + key);
                d.setDescription("Traffic anomaly from " + src + ": " + rule);
                d.setSeverity(Severity.MEDIUM);
                d.setRawScore(45);
                return d;
            }
        }

        return null;
    }

    private boolean isTrusted(String ip) {
        String[] parts = ip.split("\\.", -1);
        if (parts.length != 4) return false;
        int[] octets = new int[4];
        try {
            for (int i = 0; i < parts.length; i++) {
                octets[i] = Integer.parseInt(parts[i]);
                if (octets[i] < 0 || octets[i] > 255) return false;
            }
        } catch (NumberFormatException e) {
            return false;
        }
        return octets[0] == 10
                || (octets[0] == 192 && octets[1] == 168)
                || (octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31);
    }
}
