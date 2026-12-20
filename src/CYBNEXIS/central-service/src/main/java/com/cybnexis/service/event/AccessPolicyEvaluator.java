package com.cybnexis.service.event;

import com.cybnexis.service.config.CybnexisProperties;
import org.springframework.stereotype.Component;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

@Component
public class AccessPolicyEvaluator {

    private static final Pattern IPV4_LITERAL = Pattern.compile(
            "^(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(?:\\.(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}$");
    private static final Pattern IPV6_CHARS = Pattern.compile("^[0-9A-Fa-f:.]+$");

    public Optional<RuleDetection> evaluate(CentralEvent event,
                                            CybnexisProperties.AccessPolicy policy,
                                            String safeIp) {
        String eventType = event.eventType() == null
                ? ""
                : event.eventType().trim().toUpperCase(Locale.ROOT);
        if ("UNAUTHORIZED_ACCESS".equals(eventType)
                || "ACCESS_POLICY_VIOLATION".equals(eventType)) {
            return Optional.of(new RuleDetection(
                    "ACCESS_POLICY",
                    "HIGH",
                    65,
                    "eventType=" + eventType,
                    "Access policy event flagged from " + safeIp + " requiring analyst review."));
        }

        Integer destPort = event.destinationPort();
        if (destPort == null || destPort < 0 || destPort > 65535) {
            return Optional.empty();
        }

        boolean trusted = isTrustedAddress(event.sourceAddress(), policy.getTrustedCidrs());
        List<Integer> restricted = policy.getRestrictedPorts();
        if (!trusted && restricted != null && restricted.contains(destPort)) {
            boolean highSeverity = policy.getHighSeverityPorts() != null
                    && policy.getHighSeverityPorts().contains(destPort);
            return Optional.of(new RuleDetection(
                    "ACCESS_POLICY",
                    highSeverity ? "HIGH" : "MEDIUM",
                    60,
                    "RESTRICTED_PORT=" + destPort,
                    "Unauthorized external access attempt from " + safeIp
                            + " to restricted port " + destPort + "."));
        }

        String protocol = event.protocol() == null
                ? ""
                : event.protocol().trim().toUpperCase(Locale.ROOT);
        Map<String, String> violations = policy.getProtocolViolations();
        if (!protocol.isEmpty() && violations != null) {
            String key = destPort + ":" + protocol;
            String ruleText = violations.get(key);
            if (ruleText != null && !ruleText.isBlank()) {
                return Optional.of(new RuleDetection(
                        "ACCESS_POLICY",
                        "MEDIUM",
                        45,
                        "PROTOCOL_VIOLATION=" + key,
                        "Access protocol anomaly from " + safeIp + ": " + ruleText.trim()));
            }
        }
        return Optional.empty();
    }

    public boolean isTrustedAddress(String address, List<String> trustedCidrs) {
        if (address == null || address.isBlank() || trustedCidrs == null || trustedCidrs.isEmpty()) {
            return false;
        }
        InetAddress parsed = parseNumericIp(address.trim());
        if (parsed == null) {
            // Fail closed on malformed/non-numeric addresses so policy checks cannot be bypassed.
            return false;
        }
        for (String cidr : trustedCidrs) {
            if (matchesCidr(parsed, cidr)) {
                return true;
            }
        }
        return false;
    }

    private static boolean matchesCidr(InetAddress target, String cidr) {
        if (cidr == null || cidr.isBlank()) return false;
        String trimmed = cidr.trim();
        int slash = trimmed.indexOf('/');
        String networkPart = slash >= 0 ? trimmed.substring(0, slash) : trimmed;
        InetAddress networkAddr = parseNumericIp(networkPart);
        if (networkAddr == null) return false;

        byte[] targetBytes = target.getAddress();
        byte[] networkBytes = networkAddr.getAddress();
        if (targetBytes.length != networkBytes.length) return false;

        int maxBits = targetBytes.length * 8;
        int prefixLength = maxBits;
        if (slash >= 0) {
            try {
                prefixLength = Integer.parseInt(trimmed.substring(slash + 1).trim());
            } catch (NumberFormatException ex) {
                return false;
            }
            if (prefixLength < 0 || prefixLength > maxBits) {
                return false;
            }
        }

        int fullBytes = prefixLength / 8;
        int remainingBits = prefixLength % 8;
        for (int i = 0; i < fullBytes; i++) {
            if (targetBytes[i] != networkBytes[i]) return false;
        }
        if (remainingBits > 0) {
            int mask = (0xFF << (8 - remainingBits)) & 0xFF;
            return (targetBytes[fullBytes] & mask) == (networkBytes[fullBytes] & mask);
        }
        return true;
    }

    private static InetAddress parseNumericIp(String raw) {
        if (raw == null || raw.isEmpty()) return null;
        if (raw.contains(":")) {
            if (!IPV6_CHARS.matcher(raw).matches()) return null;
        } else if (!IPV4_LITERAL.matcher(raw).matches()) {
            return null;
        }
        try {
            return InetAddress.getByName(raw);
        } catch (UnknownHostException ex) {
            return null;
        }
    }
}
