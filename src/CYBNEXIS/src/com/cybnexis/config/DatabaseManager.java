package com.cybnexis.config;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.sql.*;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;

/**
 * Manages a simple JDBC connection pool and handles first-run schema initialisation.
 * Singleton.
 */
public class DatabaseManager {

    private static final Logger LOG = Logger.getLogger(DatabaseManager.class.getName());

    private static DatabaseManager instance;
    private final AppConfig config = AppConfig.getInstance();
    private final BlockingQueue<Connection> pool;
    private boolean initialised = false;

    private DatabaseManager() {
        int poolSize = config.getDbPoolSize();
        if (poolSize < 1 || poolSize > 50) {
            throw new IllegalArgumentException("db.pool.size must be between 1 and 50.");
        }
        validateDatabaseTransport(config.getDbUrl());
        pool = new ArrayBlockingQueue<>(poolSize);
        try {
            Class.forName("com.mysql.cj.jdbc.Driver");
            for (int i = 0; i < poolSize; i++) {
                pool.offer(createConnection());
            }
            LOG.info("[DB] Connection pool created (" + poolSize + " connections)");
        } catch (ClassNotFoundException e) {
            throw new RuntimeException("MySQL JDBC driver not found. Place mysql-connector-j.jar in lib/", e);
        } catch (SQLException e) {
            for (Connection connection : pool) {
                try { connection.close(); }
                catch (SQLException cleanupException) {
                    LOG.warning("[DB] A partially initialized connection could not be closed.");
                }
            }
            pool.clear();
            throw new RuntimeException("Cannot connect to the configured database. Check the database URL, username, password, and MySQL availability.");
        }
    }

    private void validateDatabaseTransport(String url) {
        try {
            if (url == null || !url.startsWith("jdbc:mysql://")) {
                throw new IllegalArgumentException("Invalid database URL configuration.");
            }
            java.net.URI uri = java.net.URI.create(url.substring("jdbc:".length()));
            String host = uri.getHost();
            boolean local = host == null || host.equalsIgnoreCase("localhost")
                    || host.equals("127.0.0.1") || host.equals("::1");
            String query = uri.getQuery() == null ? "" : uri.getQuery().toLowerCase(java.util.Locale.ROOT);
            boolean transportDisabled = query.contains("sslmode=disabled")
                    || query.contains("usessl=false");
            if (!local && transportDisabled) {
                throw new IllegalArgumentException("TLS must be enabled for remote database connections.");
            }
            if (!local && !query.contains("sslmode=verify_identity")) {
                throw new IllegalArgumentException("Remote database connections require sslMode=VERIFY_IDENTITY.");
            }
            if (local && transportDisabled) {
                LOG.warning("[DB] TLS is disabled for localhost development only.");
            }
        } catch (IllegalArgumentException ex) {
            if (ex.getMessage() != null && ex.getMessage().contains("TLS must be enabled")) throw ex;
            throw new IllegalArgumentException("Invalid database URL configuration.");
        }
    }

    public static synchronized DatabaseManager getInstance() {
        if (instance == null) instance = new DatabaseManager();
        return instance;
    }

    // ── Connection pool ───────────────────────────────────────
    private Connection createConnection() throws SQLException {
        return DriverManager.getConnection(
                config.getDbUrl(),
                config.getDbUsername(),
                config.getDbPassword());
    }

    /** Borrow a connection from the pool (blocks until one is available). */
    public Connection getConnection() throws SQLException {
        try {
            Connection conn = pool.poll(10, TimeUnit.SECONDS);
            if (conn == null) throw new SQLException("Timed out waiting for a database connection (pool exhausted).");
            if (conn.isClosed() || !conn.isValid(2)) {
                try { conn.close(); }
                catch (SQLException cleanupException) {
                    LOG.warning("[DB] An invalid connection could not be closed.");
                }
                conn = createConnection();
            }
            return conn;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new SQLException("Interrupted waiting for DB connection", e);
        }
    }

    /** Return a connection to the pool. Always call in a finally block. */
    public void releaseConnection(Connection conn) {
        if (conn == null) return;
        try {
            if (conn.isClosed() || !pool.offer(conn)) conn.close();
        } catch (SQLException ex) {
            LOG.warning("[DB] A database connection could not be returned to the pool.");
        }
    }

    // ── Schema init ───────────────────────────────────────────
    /** Apply schema.sql when required tables are missing. */
    public synchronized void initSchemaIfNeeded() {
        if (initialised) return;
        Connection conn = null;
        try {
            conn = getConnection();
            DatabaseMetaData meta = conn.getMetaData();
            if (!requiredTablesExist(meta, conn.getCatalog())) {
                LOG.info("[DB] Running schema initialisation...");
                executeSqlScript(conn, "sql/schema.sql");
                if (!requiredTablesExist(meta, conn.getCatalog())) {
                    throw new SQLException("Schema initialization did not create all required tables.");
                }
                LOG.info("[DB] Schema created. Create the first administrator in the setup screen.");
            } else {
                LOG.info("[DB] Schema already exists. Skipping init.");
            }
            ensureSimulationColumn(conn);
            initialised = true;
        } catch (SQLException e) {
            LOG.severe("[DB] Schema initialization failed (SQLState " + e.getSQLState()
                    + ", code " + e.getErrorCode() + ").");
            throw new RuntimeException("Database initialisation failed", e);
        } finally {
            releaseConnection(conn);
        }
    }

    private boolean requiredTablesExist(DatabaseMetaData meta, String catalog) throws SQLException {
        String[] required = {"users", "network_events", "ip_records", "detections",
                "threat_scores", "alerts", "incidents", "incident_alerts", "evidence",
                "blocklist", "blocklist_history", "audit_logs"};
        for (String table : required) {
            try (ResultSet rs = meta.getTables(catalog, null, table, new String[]{"TABLE"})) {
                if (!rs.next()) return false;
            }
        }
        return true;
    }

    private void ensureSimulationColumn(Connection conn) throws SQLException {
        try (ResultSet columns = conn.getMetaData().getColumns(conn.getCatalog(), null,
                "network_events", "simulated")) {
            if (columns.next()) return;
        }
        try (Statement statement = conn.createStatement()) {
            statement.execute("ALTER TABLE network_events ADD COLUMN simulated TINYINT(1) NOT NULL DEFAULT 1");
        }
    }

    private void executeSqlScript(Connection conn, String resourcePath) throws SQLException {
        InputStream is = getClass().getClassLoader().getResourceAsStream(resourcePath);
        if (is == null) {
            // Try as a file path
            java.io.File f = new java.io.File(resourcePath);
            if (f.exists()) {
                try { is = new java.io.FileInputStream(f); }
                catch (IOException ex) { throw new SQLException("Cannot open " + resourcePath, ex); }
            } else {
                throw new SQLException("SQL script not found: " + resourcePath);
            }
        }

        try (BufferedReader reader = new BufferedReader(new InputStreamReader(is))) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (line.startsWith("--") || line.isEmpty()) continue;
                sb.append(line).append(" ");
                if (line.endsWith(";")) {
                    String sql = sb.toString().trim();
                    if (!sql.isEmpty()) {
                        try (Statement st = conn.createStatement()) {
                            st.execute(sql);
                        }
                    }
                    sb.setLength(0);
                }
            }
        } catch (IOException e) {
            throw new SQLException("Failed to read SQL script", e);
        }
    }

    // ── Utility helpers ───────────────────────────────────────
    public void closeQuietly(AutoCloseable... closeables) {
        for (AutoCloseable c : closeables) {
            if (c != null) try { c.close(); } catch (Exception ex) {
                LOG.warning("[DB] Failed to close a database resource.");
            }
        }
    }
}
