package com.cybnexis.service.health;

import org.springframework.stereotype.Component;
import org.springframework.beans.factory.annotation.Value;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Optional;

@Component
public class DatabaseReadiness {

    private final Optional<DataSource> dataSource;
    private final boolean configured;

    public DatabaseReadiness(Optional<DataSource> dataSource,
                             @Value("${spring.datasource.url:}") String datasourceUrl) {
        this.dataSource = dataSource;
        this.configured = datasourceUrl != null && !datasourceUrl.isBlank()
                && dataSource.isPresent();
    }

    public Result check() {
        if (!configured) {
            return new Result(true, false, true);
        }
        try (Connection connection = dataSource.orElseThrow().getConnection()) {
            boolean available = connection.isValid(2);
            return new Result(available, true, available);
        } catch (SQLException | RuntimeException ex) {
            return new Result(false, true, false);
        }
    }

    public record Result(boolean ready, boolean configured, boolean available) {}
}
