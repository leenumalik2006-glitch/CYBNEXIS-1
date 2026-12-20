package com.cybnexis.service;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.security.servlet.UserDetailsServiceAutoConfiguration;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication(exclude = UserDetailsServiceAutoConfiguration.class)
@EnableScheduling
public class CybnexisCentralServiceApplication {

    public static void main(String[] args) {
        if (args.length == 1 && "--cybnexis.flyway-only".equals(args[0])) {
            FlywayOnlyRunner.run();
            return;
        }
        SpringApplication.run(CybnexisCentralServiceApplication.class, args);
    }
}
