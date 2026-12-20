package com.cybnexis.config;

import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

/**
 * Loads and exposes application configuration from config.properties.
 * Singleton — call AppConfig.getInstance() everywhere.
 */
public class AppConfig {

    private static AppConfig instance;
    private final Properties props = new Properties();

    private AppConfig() {
        try (InputStream is = getClass().getClassLoader().getResourceAsStream("config.properties")) {
            if (is != null) {
                props.load(is);
            } else {
                System.err.println("[AppConfig] WARNING: config.properties not found on classpath. Using defaults.");
            }
        } catch (IOException e) {
            System.err.println("[AppConfig] Failed to load config.properties.");
        }
        overrideFromEnvironment("db.url", "CYBNEXIS_DB_URL");
        overrideFromEnvironment("db.username", "CYBNEXIS_DB_USERNAME");
    }

    public static synchronized AppConfig getInstance() {
        if (instance == null) instance = new AppConfig();
        return instance;
    }

    // ── Generic getters ───────────────────────────────────────
    public String get(String key, String defaultValue) {
        return props.getProperty(key, defaultValue);
    }

    private void overrideFromEnvironment(String property, String environmentVariable) {
        String value = System.getenv(environmentVariable);
        if (value != null && !value.isBlank()) props.setProperty(property, value.trim());
    }

    public int getInt(String key, int defaultValue) {
        try { return Integer.parseInt(props.getProperty(key)); }
        catch (Exception e) { return defaultValue; }
    }

    public long getLong(String key, long defaultValue) {
        try { return Long.parseLong(props.getProperty(key)); }
        catch (Exception e) { return defaultValue; }
    }

    public double getDouble(String key, double defaultValue) {
        try { return Double.parseDouble(props.getProperty(key)); }
        catch (Exception e) { return defaultValue; }
    }

    // ── Database ──────────────────────────────────────────────
    public String getDbUrl()      { return get("db.url", ""); }
    public String getDbUsername() { return get("db.username", ""); }
    public String getDbPassword() {
        String password = System.getenv("CYBNEXIS_DB_PASSWORD");
        return password == null ? "" : password;
    }
    public int    getDbPoolSize() { return getInt("db.pool.size", 5); }

    // ── Detection thresholds ──────────────────────────────────
    public int  getBruteForceThreshold()     { return getInt("bruteforce.threshold",    5);   }
    public long getBruteForceWindowSecs()    { return getLong("bruteforce.window.seconds", 60); }
    public int  getPortScanThreshold()       { return getInt("portscan.threshold",      15);  }
    public long getPortScanWindowSecs()      { return getLong("portscan.window.seconds", 30); }
    public int  getDDoSSingleThreshold()     { return getInt("ddos.single.threshold",   100); }
    public long getDDoSSingleWindowSecs()    { return getLong("ddos.single.window.seconds", 10); }
    public int  getDDoSTotalThreshold()      { return getInt("ddos.total.threshold",    500); }
    public long getDDoSTotalWindowSecs()     { return getLong("ddos.total.window.seconds", 10); }

    // ── Threat scoring weights ────────────────────────────────
    public double getWeightFrequency()   { return getDouble("score.weight.frequency",   0.30); }
    public double getWeightSeverity()    { return getDouble("score.weight.severity",    0.35); }
    public double getWeightReputation()  { return getDouble("score.weight.reputation",  0.25); }
    public double getWeightCategory()    { return getDouble("score.weight.category",    0.10); }

    // ── Classification thresholds ─────────────────────────────
    public double getClassifyCritical()  { return getDouble("classify.critical", 80); }
    public double getClassifyHigh()      { return getDouble("classify.high",     60); }
    public double getClassifyMedium()    { return getDouble("classify.medium",   40); }

    // ── Paths ─────────────────────────────────────────────────
    public String getEvidenceDir()       { return get("evidence.dir", "evidence"); }
    public String getReportsDir()        { return get("reports.dir",  "reports");  }

    // ── Generator ─────────────────────────────────────────────
    public long   getGeneratorTickMs()   { return getLong("generator.tick.ms", 500); }
    public String getDefaultScenario()   { return get("generator.default.scenario", "MIXED_NORMAL"); }

    // ── UI ────────────────────────────────────────────────────
    public int    getDashboardRefreshMs(){ return getInt("ui.dashboard.refresh.ms", 2000); }
    public int    getDetectorMaxTrackedIps() { return getInt("detection.max.tracked.ips", 4096); }
}
