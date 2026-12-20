package com.cybnexis.collector.host;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Narrowly scoped, passive, host-local Windows TCP socket metadata observer.
 * Polls OS socket tables ({@code netstat -ano -p TCP}) without packet capture,
 * payload inspection, or privilege escalation, and emits RFC 5424 Syslog
 * datagrams to the local CYBNEXIS Syslog collector on loopback UDP.
 */
public final class HostLocalTelemetryObserver {

    private static final System.Logger LOGGER =
            System.getLogger(HostLocalTelemetryObserver.class.getName());
    private static final Pattern TCP_LINE = Pattern.compile(
            "^\\s*TCP\\s+(\\S+)\\s+(\\S+)\\s+(\\S+)\\s+(\\d+)\\s*$",
            Pattern.CASE_INSENSITIVE);
    private static final int DEFAULT_MAX_TRACKED = 4096;
    private static final Set<String> TRACKED_STATES = Set.of("ESTABLISHED");

    private final InetAddress targetAddress;
    private final int targetPort;
    private final int intervalSeconds;
    private final int maxPolls;
    private final String hostname;
    private final Map<String, Instant> seenConnections;

    public HostLocalTelemetryObserver(String targetHost, int targetPort,
                                      int intervalSeconds, int maxPolls,
                                      int maxTracked) throws Exception {
        InetAddress resolved = InetAddress.getByName(
                targetHost == null || targetHost.isBlank() ? "127.0.0.1" : targetHost.trim());
        if (!resolved.isLoopbackAddress()) {
            throw new IllegalArgumentException(
                    "Host-local observer must deliver only to loopback.");
        }
        if (targetPort < 1 || targetPort > 65535) {
            throw new IllegalArgumentException("Target Syslog UDP port is invalid.");
        }
        if (intervalSeconds < 1 || intervalSeconds > 3600) {
            throw new IllegalArgumentException("Poll interval must be 1..3600 seconds.");
        }
        if (maxTracked < 16 || maxTracked > 65536) {
            throw new IllegalArgumentException("Max tracked connections must be 16..65536.");
        }
        this.targetAddress = resolved;
        this.targetPort = targetPort;
        this.intervalSeconds = intervalSeconds;
        this.maxPolls = maxPolls;
        this.hostname = sanitizeToken(resolveHostname(), "localhost", 255);
        this.seenConnections = new LinkedHashMap<>(256, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, Instant> eldest) {
                return size() > maxTracked;
            }
        };
    }

    public static void main(String[] args) throws Exception {
        String host = env("CYBNEXIS_HOST_OBSERVER_SYSLOG_HOST", "127.0.0.1");
        int port = integer("CYBNEXIS_HOST_OBSERVER_SYSLOG_PORT", 5514);
        int interval = integer("CYBNEXIS_HOST_OBSERVER_INTERVAL_SECONDS", 5);
        int maxPolls = integer("CYBNEXIS_HOST_OBSERVER_MAX_POLLS", 0);
        int maxTracked = integer("CYBNEXIS_HOST_OBSERVER_MAX_TRACKED", DEFAULT_MAX_TRACKED);

        HostLocalTelemetryObserver observer = new HostLocalTelemetryObserver(
                host, port, interval, maxPolls, maxTracked);
        observer.run();
    }

    public void run() throws Exception {
        volatileRunning = true;
        Runtime.getRuntime().addShutdownHook(new Thread(() -> volatileRunning = false));
        LOGGER.log(System.Logger.Level.INFO,
                "Host-local passive TCP observer started; target={0}:{1} interval={2}s",
                targetAddress.getHostAddress(), targetPort, intervalSeconds);

        int polls = 0;
        try (DatagramSocket socket = new DatagramSocket()) {
            while (volatileRunning) {
                int emitted = pollOnce(socket);
                polls++;
                if (emitted > 0) {
                    LOGGER.log(System.Logger.Level.INFO,
                            "Host-local observer emitted {0} new TCP connection event(s).",
                            emitted);
                }
                if (maxPolls > 0 && polls >= maxPolls) {
                    break;
                }
                for (int s = 0; s < intervalSeconds && volatileRunning; s++) {
                    Thread.sleep(1000L);
                }
            }
        }
    }

    private volatile boolean volatileRunning = true;

    int pollOnce(DatagramSocket socket) throws Exception {
        List<String> lines = readNetstatTcpLines();
        List<ObservedConnection> observed = parseNetstatLines(lines);
        int emitted = 0;
        Instant now = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        for (ObservedConnection conn : observed) {
            String key = conn.dedupKey();
            if (seenConnections.containsKey(key)) {
                seenConnections.get(key);
                continue;
            }
            seenConnections.put(key, now);
            String rfc5424 = formatRfc5424(conn, hostname, now);
            byte[] bytes = rfc5424.getBytes(StandardCharsets.UTF_8);
            DatagramPacket packet = new DatagramPacket(
                    bytes, bytes.length, new InetSocketAddress(targetAddress, targetPort));
            socket.send(packet);
            emitted++;
        }
        return emitted;
    }

    static List<ObservedConnection> parseNetstatLines(List<String> lines) {
        List<ObservedConnection> results = new ArrayList<>();
        if (lines == null) return results;
        for (String line : lines) {
            if (line == null) continue;
            Matcher m = TCP_LINE.matcher(line);
            if (!m.matches()) continue;
            String localRaw = m.group(1);
            String remoteRaw = m.group(2);
            String state = m.group(3).toUpperCase(Locale.ROOT);
            String pid = m.group(4);
            if (!TRACKED_STATES.contains(state)) continue;

            Endpoint local = parseEndpoint(localRaw);
            Endpoint remote = parseEndpoint(remoteRaw);
            if (local == null || remote == null) continue;
            if (isLoopbackOrUnspecified(local.address())
                    || isLoopbackOrUnspecified(remote.address())) {
                continue;
            }
            results.add(new ObservedConnection(
                    "TCP", local.address(), local.port(),
                    remote.address(), remote.port(), state, pid));
        }
        return results;
    }

    static String formatRfc5424(ObservedConnection conn, String hostname, Instant timestamp) {
        String ts = (timestamp == null ? Instant.now() : timestamp)
                .truncatedTo(ChronoUnit.MILLIS).toString();
        String host = sanitizeToken(hostname, "localhost", 255);
        String procId = sanitizeToken(conn.pid(), "-", 128);
        String sd = "[hostflow@32473"
                + " scope=\"host-local\""
                + " proto=\"" + escapeSd(conn.protocol()) + "\""
                + " localIp=\"" + escapeSd(conn.localIp()) + "\""
                + " localPort=\"" + conn.localPort() + "\""
                + " remoteIp=\"" + escapeSd(conn.remoteIp()) + "\""
                + " remotePort=\"" + conn.remotePort() + "\""
                + " state=\"" + escapeSd(conn.state()) + "\""
                + " pid=\"" + escapeSd(conn.pid()) + "\"]";
        String msg = String.format(
                "Host-local passive TCP connection observed: %s:%d -> %s:%d (%s, pid=%s)",
                conn.localIp(), conn.localPort(),
                conn.remoteIp(), conn.remotePort(),
                conn.state(), conn.pid());
        return "<14>1 " + ts + " " + host + " cybnexis-host-observer "
                + procId + " HOST_TCP_CONN " + sd + " " + msg;
    }

    private static List<String> readNetstatTcpLines() throws Exception {
        ProcessBuilder pb = new ProcessBuilder("netstat", "-ano", "-p", "TCP");
        pb.redirectErrorStream(true);
        Process process = pb.start();
        List<String> lines = new ArrayList<>();
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                lines.add(line);
            }
        }
        if (!process.waitFor(10, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            throw new IllegalStateException("netstat command timed out.");
        }
        if (process.exitValue() != 0) {
            throw new IllegalStateException("netstat exited with code " + process.exitValue());
        }
        return lines;
    }

    static Endpoint parseEndpoint(String raw) {
        if (raw == null || raw.isBlank()) return null;
        String trimmed = raw.trim();
        String addr;
        String portStr;
        if (trimmed.startsWith("[")) {
            int close = trimmed.indexOf(']');
            if (close <= 1 || close + 2 > trimmed.length() || trimmed.charAt(close + 1) != ':') {
                return null;
            }
            addr = trimmed.substring(1, close);
            portStr = trimmed.substring(close + 2);
            int pct = addr.indexOf('%');
            if (pct >= 0) addr = addr.substring(0, pct);
        } else {
            int lastColon = trimmed.lastIndexOf(':');
            if (lastColon <= 0 || lastColon == trimmed.length() - 1) return null;
            addr = trimmed.substring(0, lastColon);
            portStr = trimmed.substring(lastColon + 1);
        }
        if ("*".equals(portStr)) return null;
        int port;
        try {
            port = Integer.parseInt(portStr);
        } catch (NumberFormatException ex) {
            return null;
        }
        if (port < 0 || port > 65535) return null;
        return new Endpoint(addr, port);
    }

    static boolean isLoopbackOrUnspecified(String address) {
        if (address == null || address.isBlank()) return true;
        String lower = address.trim().toLowerCase(Locale.ROOT);
        if ("0.0.0.0".equals(lower) || "::".equals(lower) || "::1".equals(lower)
                || "0:0:0:0:0:0:0:1".equals(lower) || "*".equals(lower)) {
            return true;
        }
        return lower.startsWith("127.");
    }

    private static String escapeSd(String value) {
        if (value == null) return "";
        return value.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("]", "\\]")
                .replace("\r", "")
                .replace("\n", "");
    }

    private static String sanitizeToken(String value, String fallback, int maxLen) {
        if (value == null || value.isBlank()) return fallback;
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < value.length() && sb.length() < maxLen; i++) {
            char c = value.charAt(i);
            if (c >= 33 && c <= 126) sb.append(c);
        }
        return sb.isEmpty() ? fallback : sb.toString();
    }

    private static String resolveHostname() {
        try {
            return InetAddress.getLocalHost().getHostName();
        } catch (Exception ex) {
            String computerName = System.getenv("COMPUTERNAME");
            return computerName == null || computerName.isBlank() ? "localhost" : computerName;
        }
    }

    private static String env(String name, String fallback) {
        String v = System.getenv(name);
        return v == null || v.isBlank() ? fallback : v.trim();
    }

    private static int integer(String name, int fallback) {
        String v = System.getenv(name);
        if (v == null || v.isBlank()) return fallback;
        return Integer.parseInt(v.trim());
    }

    record Endpoint(String address, int port) {}

    record ObservedConnection(
            String protocol,
            String localIp,
            int localPort,
            String remoteIp,
            int remotePort,
            String state,
            String pid) {
        String dedupKey() {
            return protocol + "|" + localIp + ":" + localPort
                    + "->" + remoteIp + ":" + remotePort + "|" + state + "|" + pid;
        }
    }
}
