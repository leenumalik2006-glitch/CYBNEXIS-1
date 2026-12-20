package com.cybnexis.service.persistence.deployment;

import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnProperty(prefix = "spring.flyway", name = "enabled", havingValue = "true")
public class DeploymentDatabaseStartupCheck implements ApplicationRunner {

    private final DeploymentDatabaseIdentityService identityService;

    public DeploymentDatabaseStartupCheck(DeploymentDatabaseIdentityService identityService) {
        this.identityService = identityService;
    }

    @Override
    public void run(ApplicationArguments args) {
        identityService.verifyAndRecordStartup();
    }
}
