package com.cybnexis.service.organization;

import com.cybnexis.service.config.CybnexisProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class OrganizationConfiguration {

    @Bean
    DeploymentIdentity deploymentIdentity(CybnexisProperties properties) {
        return new DeploymentIdentity(properties.getDeployment().getId());
    }
}
