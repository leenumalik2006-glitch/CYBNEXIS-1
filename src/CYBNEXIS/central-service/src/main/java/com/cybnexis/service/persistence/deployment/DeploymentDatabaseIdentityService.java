package com.cybnexis.service.persistence.deployment;

import com.cybnexis.service.organization.DeploymentIdentity;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
public class DeploymentDatabaseIdentityService {

    private final DeploymentIdentityRepository repository;
    private final DeploymentIdentity deploymentIdentity;

    public DeploymentDatabaseIdentityService(DeploymentIdentityRepository repository,
                                             DeploymentIdentity deploymentIdentity) {
        this.repository = repository;
        this.deploymentIdentity = deploymentIdentity;
    }

    @Transactional
    public void verifyAndRecordStartup() {
        List<String> deploymentIds = repository.findDeploymentIds();
        if (deploymentIds.size() != 1
                || !deploymentIdentity.id().equals(deploymentIds.get(0))) {
            throw new IllegalStateException(
                    "The configured deployment identity does not match the central-service database.");
        }
        if (repository.markVerified(deploymentIdentity.id()) != 1) {
            throw new IllegalStateException(
                    "The central-service database deployment identity could not be verified.");
        }
    }
}
