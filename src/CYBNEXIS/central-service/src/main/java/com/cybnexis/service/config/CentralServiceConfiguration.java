package com.cybnexis.service.config;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import com.cybnexis.service.auth.OidcProperties;
import org.springframework.context.annotation.Configuration;

@Configuration
@EnableConfigurationProperties({CybnexisProperties.class, OidcProperties.class})
public class CentralServiceConfiguration {
}
