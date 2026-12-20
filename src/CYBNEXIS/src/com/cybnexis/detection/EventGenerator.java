package com.cybnexis.detection;

import com.cybnexis.model.NetworkEvent;
import com.cybnexis.model.enums.Protocol;

import java.util.Random;

/**
 * Generates simulated NetworkEvent objects for testing and demonstration.
 * Supports named, repeatable scenarios.
 *
 * Scenarios:
 *   MIXED_NORMAL     — normal background traffic
 *   BRUTE_FORCE      — repeated failed logins from one IP
 *   PORT_SCAN        — many distinct ports from one IP
 *   DDOS             — high-volume flood from multiple IPs
 *   SQL_INJECTION    — HTTP requests with SQLi payloads
 *   MIXED_ATTACK     — combination of above attack types
 */
public class EventGenerator {

    public enum Scenario {
        MIXED_NORMAL, BRUTE_FORCE, PORT_SCAN, DDOS, SQL_INJECTION, MIXED_ATTACK
    }

    private static final String[] NORMAL_IPS   = {"10.0.0.5","10.0.0.6","10.0.0.7","10.0.0.20","192.168.1.100"};
    private static final String[] ATTACK_IPS   = {"203.0.113.42","198.51.100.17","192.0.2.99","10.10.10.200","45.33.32.156"};
    private static final String[] INTERNAL_IPS = {"10.0.0.1","10.0.0.2","10.0.0.3"};
    private static final String[] TARGET_IPS   = {"10.0.0.1","10.0.0.50","192.168.1.1"};

    private static final String[] SQL_PAYLOADS = {
        "?id=1 OR 1=1--",
        "?user=' UNION SELECT username,password FROM users--",
        "?search='; DROP TABLE users;--",
        "?name=admin'--",
        "?id=1; SELECT * FROM information_schema.tables--",
        "?q=1 OR 'x'='x",
        "?cat=1 AND SLEEP(5)--"
    };

    private static final int[] COMMON_PORTS = {80, 443, 22, 21, 3306, 8080, 8443, 25, 53, 110};
    private static final int[] SCAN_PORTS;
    static {
        SCAN_PORTS = new int[1024];
        for (int i = 0; i < 1024; i++) SCAN_PORTS[i] = i + 1;
    }

    private final Random rng;
    private Scenario currentScenario;
    private int tickCount = 0;
    private int scanPortIndex = 0;
    private int bruteCount = 0;

    public EventGenerator(Scenario scenario) {
        this.currentScenario = scenario;
        this.rng = new Random();
    }

    public EventGenerator(String scenarioName) {
        this(parseScenario(scenarioName));
    }

    private static Scenario parseScenario(String name) {
        try { return Scenario.valueOf(name); }
        catch (Exception e) { return Scenario.MIXED_NORMAL; }
    }

    public void setScenario(Scenario scenario) {
        this.currentScenario = scenario;
        this.tickCount = 0;
        this.scanPortIndex = 0;
        this.bruteCount = 0;
    }

    public Scenario getCurrentScenario() { return currentScenario; }

    // ── Main generation method ────────────────────────────────
    /**
     * Generate one event per tick.
     * Called by DetectionEngine on a scheduled timer.
     */
    public NetworkEvent generateNext() {
        tickCount++;
        switch (currentScenario) {
            case BRUTE_FORCE:   return generateBruteForce();
            case PORT_SCAN:     return generatePortScan();
            case DDOS:          return generateDDoS();
            case SQL_INJECTION: return generateSQLInjection();
            case MIXED_ATTACK:  return generateMixedAttack();
            default:            return generateNormal();
        }
    }

    // ── Normal traffic ────────────────────────────────────────
    private NetworkEvent generateNormal() {
        String src = NORMAL_IPS[rng.nextInt(NORMAL_IPS.length)];
        String dst = TARGET_IPS[rng.nextInt(TARGET_IPS.length)];
        Protocol proto = randomProtocol();
        int dstPort = COMMON_PORTS[rng.nextInt(COMMON_PORTS.length)];
        return build(src, dst, randomHighPort(), dstPort, proto, "NORMAL_TRAFFIC",
                     "GET / HTTP/1.1 Host: " + dst, "MIXED_NORMAL");
    }

    // ── Brute Force ───────────────────────────────────────────
    private NetworkEvent generateBruteForce() {
        String attacker = ATTACK_IPS[0]; // single attacker IP
        // Mix in occasional normal traffic
        if (tickCount % 8 == 0) return generateNormal();
        bruteCount++;
        return build(attacker, TARGET_IPS[0], randomHighPort(), 22, Protocol.TCP,
                     "FAILED_LOGIN",
                     "SSH auth failed for user: " + randomUser() + " attempt=" + bruteCount,
                     "BRUTE_FORCE");
    }

    // ── Port Scan ─────────────────────────────────────────────
    private NetworkEvent generatePortScan() {
        String attacker = ATTACK_IPS[1];
        int port = SCAN_PORTS[scanPortIndex % SCAN_PORTS.length];
        scanPortIndex++;
        return build(attacker, TARGET_IPS[0], randomHighPort(), port, Protocol.TCP,
                     "PORT_PROBE", "SYN to port " + port, "PORT_SCAN");
    }

    // ── DDoS ──────────────────────────────────────────────────
    private NetworkEvent generateDDoS() {
        // Multiple attackers, same target
        String src = ATTACK_IPS[rng.nextInt(ATTACK_IPS.length)];
        return build(src, TARGET_IPS[0], randomHighPort(), 80, Protocol.HTTP,
                     "HTTP_FLOOD", "GET / HTTP/1.1", "DDOS");
    }

    // ── SQL Injection ─────────────────────────────────────────
    private NetworkEvent generateSQLInjection() {
        String attacker = ATTACK_IPS[2];
        String payload = SQL_PAYLOADS[tickCount % SQL_PAYLOADS.length];
        return build(attacker, TARGET_IPS[1], randomHighPort(), 80, Protocol.HTTP,
                     "HTTP_REQUEST", "GET " + payload + " HTTP/1.1", "SQL_INJECTION");
    }

    // ── Mixed Attack ──────────────────────────────────────────
    private NetworkEvent generateMixedAttack() {
        int mod = tickCount % 20;
        if      (mod < 6)  return generateBruteForce();
        else if (mod < 10) return generatePortScan();
        else if (mod < 14) return generateDDoS();
        else if (mod < 17) return generateSQLInjection();
        else               return generateNormal();
    }

    // ── Helpers ───────────────────────────────────────────────
    private NetworkEvent build(String src, String dst, int srcPort, int dstPort,
                                Protocol proto, String type, String detail, String scenario) {
        NetworkEvent event = new NetworkEvent(src, dst, srcPort, dstPort, proto, type, detail, scenario);
        event.setSimulated(true);
        return event;
    }

    private Protocol randomProtocol() {
        Protocol[] opts = {Protocol.TCP, Protocol.UDP, Protocol.HTTP, Protocol.HTTPS};
        return opts[rng.nextInt(opts.length)];
    }

    private int randomHighPort() { return 1024 + rng.nextInt(64511); }

    private String randomUser() {
        String[] users = {"admin","root","user","test","oracle","postgres","ubuntu"};
        return users[rng.nextInt(users.length)];
    }
}
