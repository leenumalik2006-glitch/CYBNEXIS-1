package com.cybnexis.ui.fx;

import org.junit.jupiter.api.Test;

import java.net.ConnectException;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MainControllerAuthenticationFailureTest {

    @Test
    void connectionFailureExplainsUnavailableServicesWithoutLeakingDetails() {
        String message = MainController.authenticationFailure(
                new ConnectException("access_token=must-not-be-shown"));

        assertTrue(message.contains("Cannot reach the configured OIDC or Central service."));
        assertTrue(message.contains("Confirm Keycloak and Central are running"));
        assertFalse(message.contains("must-not-be-shown"));
        assertFalse(message.contains("access_token"));
    }
}
