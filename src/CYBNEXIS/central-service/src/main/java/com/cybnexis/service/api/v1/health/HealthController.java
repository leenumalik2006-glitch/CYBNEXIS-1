package com.cybnexis.service.api.v1.health;

import com.cybnexis.service.health.DatabaseReadiness;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/health")
public class HealthController {

    private final DatabaseReadiness databaseReadiness;

    public HealthController(DatabaseReadiness databaseReadiness) {
        this.databaseReadiness = databaseReadiness;
    }

    @GetMapping("/live")
    public Map<String, Object> liveness() {
        return Map.of(
                "status", "UP",
                "timestamp", Instant.now().toString()
        );
    }

    @GetMapping("/ready")
    public ResponseEntity<Map<String, Object>> readiness() {
        DatabaseReadiness.Result result = databaseReadiness.check();
        HttpStatus status = result.ready() ? HttpStatus.OK : HttpStatus.SERVICE_UNAVAILABLE;
        return ResponseEntity.status(status).body(Map.of(
                "status", result.ready() ? "READY" : "NOT_READY",
                "database", result.configured() ? (result.available() ? "UP" : "DOWN") : "NOT_CONFIGURED",
                "timestamp", Instant.now().toString()
        ));
    }
}
