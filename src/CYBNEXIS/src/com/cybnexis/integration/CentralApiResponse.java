package com.cybnexis.integration;

import java.util.Map;

public record CentralApiResponse(int status, Map<String, String> headers, String body) {}
