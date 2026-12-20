package com.cybnexis.service;

import com.cybnexis.service.persistence.CentralServiceFlywayMigrationStrategy;
import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.MigrationInfoService;

import java.util.Map;

public final class FlywayOnlyRunner {

    private FlywayOnlyRunner() {
    }

    public static void run() {
        String url = requiredEnvironment("CYBNEXIS_DATABASE_URL");
        String username = requiredEnvironment("CYBNEXIS_DATABASE_USERNAME");
        String password = requiredEnvironment("CYBNEXIS_DATABASE_PASSWORD");
        String deploymentId = requiredEnvironment("CYBNEXIS_DEPLOYMENT_ID");

        if (!"cybnexis_local".equals(username)
                || !url.startsWith(
                        "jdbc:mysql://127.0.0.1:3306/cybnexis_local?")
                || !url.contains("sslMode=VERIFY_IDENTITY")
                || !deploymentId.matches("[A-Za-z0-9._-]{1,64}")) {
            throw new IllegalArgumentException(
                    "Flyway-only mode requires the configured loopback MySQL database, strict TLS identity verification, and a valid deployment ID.");
        }

        HikariConfig dataSourceConfig = new HikariConfig();
        dataSourceConfig.setJdbcUrl(url);
        dataSourceConfig.setUsername(username);
        dataSourceConfig.setPassword(password);
        dataSourceConfig.setMaximumPoolSize(2);
        dataSourceConfig.setMinimumIdle(0);
        dataSourceConfig.setConnectionTimeout(5000);
        dataSourceConfig.setPoolName("CybnexisFlywayOnly");

        try (HikariDataSource dataSource =
                     new HikariDataSource(dataSourceConfig)) {
            Flyway flyway = Flyway.configure()
                    .dataSource(dataSource)
                    .locations("classpath:db/migration")
                    .validateOnMigrate(true)
                    .baselineOnMigrate(false)
                    .cleanDisabled(true)
                    .outOfOrder(false)
                    .placeholders(Map.of("deploymentId", deploymentId))
                    .load();
            new CentralServiceFlywayMigrationStrategy(dataSource)
                    .migrate(flyway);
            MigrationInfoService info = flyway.info();
            System.out.printf(
                    "PASS: Flyway-only run completed; history has %d applied migration(s); no HTTP listener or collectors started.%n",
                    info.applied().length);
        }
    }

    private static String requiredEnvironment(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(
                    "Required environment variable is missing: " + name);
        }
        return value;
    }
}
