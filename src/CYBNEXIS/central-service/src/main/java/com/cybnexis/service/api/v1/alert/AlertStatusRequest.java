package com.cybnexis.service.api.v1.alert;

import com.cybnexis.service.alert.AlertStatus;
import jakarta.validation.constraints.NotNull;

public record AlertStatusRequest(@NotNull AlertStatus status) {}
