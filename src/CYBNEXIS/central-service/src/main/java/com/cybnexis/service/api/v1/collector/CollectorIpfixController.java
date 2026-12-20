package com.cybnexis.service.api.v1.collector;

import com.cybnexis.service.event.EventBatchResult;
import com.cybnexis.service.api.v1.event.EventRequest;
import com.cybnexis.service.event.EventSourceKind;
import com.cybnexis.service.event.EventIngestionService;
import com.cybnexis.service.event.EventIngestionProtocol;
import com.cybnexis.service.organization.OrganizationContextProvider;
import org.springframework.beans.factory.annotation.Value;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.security.cert.X509Certificate;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@RestController
@RequestMapping("/api/v1/collector/ipfix")
public class CollectorIpfixController {
    private static final Pattern CN_PATTERN =
            Pattern.compile("(?:^|[,])\\s*CN=([^,]+)");

    private final EventIngestionService ingestionService;
    private final OrganizationContextProvider organizationContextProvider;
    private final String deploymentId;
    private final java.util.Set<String> allowedCollectorIds;

    public CollectorIpfixController(
            EventIngestionService ingestionService,
            OrganizationContextProvider organizationContextProvider,
            @Value("${cybnexis.collectors.allowed-ipfix-ids:}") String allowedIds,
            @Value("${cybnexis.deployment.id:}") String deploymentId) {
        this.ingestionService = ingestionService;
        this.organizationContextProvider = organizationContextProvider;
        this.deploymentId = deploymentId;
        java.util.Set<String> ids = new java.util.LinkedHashSet<>();
        if (allowedIds != null) {
            for (String id : allowedIds.split(",")) {
                if (!id.isBlank()) ids.add(id.trim());
            }
        }
        this.allowedCollectorIds = java.util.Collections.unmodifiableSet(ids);
    }

    @PostMapping("/batches")
    public EventBatchResult batch(@Valid @RequestBody CollectorBatchRequest request,
                                  HttpServletRequest httpRequest) {
        if (request == null || request.batchId() == null || request.batchId().isBlank()
                || request.checksum() == null
                || !request.checksum().matches("[0-9a-fA-F]{64}")) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "Collector batch identity and SHA-256 checksum are required.");
        }
        if (request == null || request.events() == null
                || request.events().isEmpty()
                || request.events().size() > 100) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "The IPFIX batch must contain between 1 and 100 events.");
        }
        X509Certificate[] certificates = (X509Certificate[])
                httpRequest.getAttribute("jakarta.servlet.request.X509Certificate");
        if (certificates == null || certificates.length == 0) {
            certificates = (X509Certificate[])
                    httpRequest.getAttribute("javax.servlet.request.X509Certificate");
        }
        if (certificates == null || certificates.length == 0) {
            certificates = (X509Certificate[])
                    httpRequest.getAttribute("javax.servlet.request.X509Certificate");
        }
        if (certificates == null || certificates.length == 0) {
            throw new ResponseStatusException(
                    HttpStatus.UNAUTHORIZED,
                    "Mutual TLS collector certificate is required.");
        }
        String certificateCollectorId = commonName(certificates[0]);
        try {
            certificates[0].checkValidity();
        } catch (java.security.cert.CertificateException ex) {
            throw new ResponseStatusException(
                    HttpStatus.FORBIDDEN, "Collector certificate is expired or not yet valid.");
        }
        String headerCollectorId =
                httpRequest.getHeader("X-CYBNEXIS-Collector-ID");
        if (certificateCollectorId == null
                || headerCollectorId == null
                || !certificateCollectorId.equals(headerCollectorId)) {
            throw new ResponseStatusException(
                    HttpStatus.FORBIDDEN,
                    "Collector certificate and deployment identity do not match.");
        }
        if (allowedCollectorIds.isEmpty()
                || !allowedCollectorIds.contains(certificateCollectorId)) {
            throw new ResponseStatusException(
                    HttpStatus.FORBIDDEN,
                    "Collector certificate is not in the approved collector registry.");
        }
        String headerDeploymentId =
                httpRequest.getHeader("X-CYBNEXIS-Deployment-ID");
        if (headerDeploymentId == null
                || headerDeploymentId.isBlank()) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "Collector deployment identity is required.");
        }
        String trustedDeploymentId =
                organizationContextProvider.requireCurrent().deploymentId();
        if (!trustedDeploymentId.equals(headerDeploymentId)
                || !trustedDeploymentId.equals(deploymentId)) {
            throw new ResponseStatusException(
                    HttpStatus.FORBIDDEN,
                    "Collector deployment identity is not trusted.");
        }
        for (EventRequest event : request.events()) {
            if (event == null
                    || !headerCollectorId.equals(event.collectorId())
                    || event.sourceKind() != EventSourceKind.NETWORK_FLOW
                    || !"IPFIX_FLOW".equals(event.eventType())) {
                throw new ResponseStatusException(
                        HttpStatus.FORBIDDEN,
                        "IPFIX event identity is not authenticated.");
            }
        }
        if (!CollectorBatchChecksum.matches(request.events(), request.checksum())) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "Collector batch checksum does not match its events.");
        }
        EventBatchResult result =
                ingestionService.accept(
                        request.events(), headerCollectorId,
                        EventIngestionProtocol.IPFIX);
        return new EventBatchResult(
                result.accepted(),
                result.rejected(),
                result.acceptedCount(),
                result.duplicateCount(),
                result.rejectedCount(),
                result.queueSaturated(),
                request.batchId(),
                request.checksum());
    }

    private String commonName(X509Certificate certificate) {
        if (certificate == null) return null;
        Matcher matcher = CN_PATTERN.matcher(
                certificate.getSubjectX500Principal().getName());
        return matcher.find() ? matcher.group(1).trim() : null;
    }

    public record CollectorBatchRequest(
            List<@Valid EventRequest> events,
            String batchId,
            String collectorId,
            String checksum) {}
}
