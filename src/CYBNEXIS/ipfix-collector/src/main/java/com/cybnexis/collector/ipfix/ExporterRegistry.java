package com.cybnexis.collector.ipfix;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;

public final class ExporterRegistry {
    private final List<ExporterRegistration> exporters;

    public ExporterRegistry(List<ExporterRegistration> exporters) {
        if (exporters == null) throw new IllegalArgumentException("Exporter list is required.");
        this.exporters = List.copyOf(exporters);
    }

    public int exportersSize() {
        return exporters.size();
    }

    public boolean permits(String ipAddress) {
        if (ipAddress == null) return false;
        for (ExporterRegistration exporter : exporters) {
            if (exporter.enabled() && exporter.matches(ipAddress)) return true;
        }
        return false;
    }

    public static final class ExporterRegistration {
        private final boolean enabled;
        private final byte[] network;
        private final int prefixLength;

        public ExporterRegistration(String cidr, boolean enabled) {
            if (cidr == null || cidr.isBlank()) {
                throw new IllegalArgumentException("Exporter CIDR is required.");
            }
            this.enabled = enabled;
            try {
                String[] parts = cidr.trim().split("/", -1);
                if (parts.length > 2) {
                    throw new IllegalArgumentException(
                            "Invalid exporter CIDR: " + cidr);
                }
                network = parseAddressLiteral(parts[0]);
                int maxPrefixLength = network.length * 8;
                if (parts.length == 1) {
                    prefixLength = maxPrefixLength;
                } else {
                    if (!parts[1].matches("[0-9]{1,3}")) {
                        throw new IllegalArgumentException(
                                "Invalid exporter CIDR: " + cidr);
                    }
                    prefixLength = Integer.parseInt(parts[1]);
                    if (prefixLength > maxPrefixLength) {
                        throw new IllegalArgumentException(
                                "Invalid exporter CIDR: " + cidr);
                    }
                }
            } catch (UnknownHostException | NumberFormatException ex) {
                throw new IllegalArgumentException(
                        "Invalid exporter CIDR: " + cidr, ex);
            }
        }

        public boolean enabled() {
            return enabled;
        }

        public boolean matches(String ipAddress) {
            try {
                if (ipAddress == null) return false;
                String addressLiteral = ipAddress;
                int scopeSeparator = addressLiteral.indexOf('%');
                if (scopeSeparator >= 0) {
                    if (addressLiteral.indexOf(':') < 0
                            || scopeSeparator == 0
                            || scopeSeparator == addressLiteral.length() - 1
                            || addressLiteral.indexOf('%', scopeSeparator + 1) >= 0
                            || !addressLiteral.substring(scopeSeparator + 1)
                                    .matches("[A-Za-z0-9_.-]+")) {
                        return false;
                    }
                    addressLiteral = addressLiteral.substring(0, scopeSeparator);
                }
                byte[] address = parseAddressLiteral(addressLiteral);
                if (address.length != network.length) return false;
                int fullBytes = prefixLength / 8;
                int remaining = prefixLength % 8;
                for (int i = 0; i < fullBytes; i++) {
                    if (address[i] != network[i]) return false;
                }
                if (remaining > 0) {
                    int mask = 0xff << (8 - remaining);
                    if ((address[fullBytes] & mask) != (network[fullBytes] & mask)) {
                        return false;
                    }
                }
                return true;
            } catch (IllegalArgumentException | UnknownHostException ex) {
                return false;
            }
        }

        private static byte[] parseAddressLiteral(String value)
                throws UnknownHostException {
            if (value == null || value.isBlank()) {
                throw new IllegalArgumentException("IP address literal is required.");
            }
            if (value.indexOf(':') >= 0) {
                if (!value.matches("[0-9A-Fa-f:.]+")) {
                    throw new IllegalArgumentException("Invalid IPv6 address literal.");
                }
                InetAddress address = InetAddress.getByName(value);
                if (!(address instanceof Inet6Address)) {
                    throw new IllegalArgumentException("Invalid IPv6 address literal.");
                }
                return address.getAddress();
            }

            String[] octets = value.split("\\.", -1);
            if (octets.length != 4) {
                throw new IllegalArgumentException("Invalid IPv4 address literal.");
            }
            byte[] address = new byte[4];
            for (int i = 0; i < octets.length; i++) {
                if (!octets[i].matches("0|[1-9][0-9]{0,2}")) {
                    throw new IllegalArgumentException("Invalid IPv4 address literal.");
                }
                int octet = Integer.parseInt(octets[i]);
                if (octet > 255) {
                    throw new IllegalArgumentException("Invalid IPv4 address literal.");
                }
                address[i] = (byte) octet;
            }
            return address;
        }
    }
}
