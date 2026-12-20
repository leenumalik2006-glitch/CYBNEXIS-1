package com.cybnexis.service.config;

import com.cybnexis.service.persistence.CentralServiceFlywayMigrationStrategy;
import org.springframework.boot.autoconfigure.flyway.FlywayMigrationStrategy;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import javax.sql.DataSource;

@Configuration
public class FlywaySafetyConfiguration {

    @Bean
    @ConditionalOnProperty(prefix = "spring.flyway", name = "enabled", havingValue = "true")
    FlywayMigrationStrategy centralServiceFlywayMigrationStrategy(DataSource dataSource) {
        return new CentralServiceFlywayMigrationStrategy(dataSource);
    }
}
