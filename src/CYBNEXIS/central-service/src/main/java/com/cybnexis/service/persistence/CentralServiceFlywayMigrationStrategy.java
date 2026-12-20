package com.cybnexis.service.persistence;

import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.FlywayException;
import org.springframework.boot.autoconfigure.flyway.FlywayMigrationStrategy;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Locale;
import java.util.Set;

public class CentralServiceFlywayMigrationStrategy implements FlywayMigrationStrategy {

    private static final String HISTORY_TABLE = "flyway_schema_history";
    private static final Set<String> CENTRAL_SERVICE_TABLES =
            Set.of(HISTORY_TABLE, "service_deployment", "central_alerts",
                    "central_incidents", "central_incident_alert_links",
                    "central_audit_events", "central_events",
                    "central_event_processing", "central_detection_results",
                    "oidc_session_cutoff");

    private final DataSource dataSource;

    public CentralServiceFlywayMigrationStrategy(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public void migrate(Flyway flyway) {
        rejectUnknownNonEmptySchema();
        flyway.migrate();
    }

    private void rejectUnknownNonEmptySchema() {
        try (Connection connection = dataSource.getConnection()) {
            DatabaseMetaData metadata = connection.getMetaData();
            String catalog = connection.getCatalog();
            String currentSchema = connection.getSchema();
            boolean historyTableExists = false;
            boolean applicationTableExists = false;
            try (ResultSet tables = metadata.getTables(catalog, null,
                    "%", new String[]{"TABLE"})) {
                while (tables.next()) {
                    String tableSchema = tables.getString("TABLE_SCHEM");
                    if (tableSchema != null && currentSchema != null
                            && !tableSchema.equalsIgnoreCase(currentSchema)) {
                        continue;
                    }
                    String tableName = tables.getString("TABLE_NAME")
                            .toLowerCase(Locale.ROOT);
                    if (!CENTRAL_SERVICE_TABLES.contains(tableName)) {
                        throw new FlywayException(
                                "The database contains objects outside the central-service schema; refusing to migrate it.");
                    }
                    if (HISTORY_TABLE.equals(tableName)) {
                        historyTableExists = true;
                    } else {
                        applicationTableExists = true;
                    }
                }
            }
            if (!historyTableExists && applicationTableExists) {
                throw new FlywayException(
                        "Central-service migrations require an empty schema without Flyway history; refusing to baseline or modify it.");
            }
        } catch (SQLException ex) {
            throw new FlywayException(
                    "Central-service schema safety validation failed; migrations were not started.",
                    ex);
        }
    }

}
