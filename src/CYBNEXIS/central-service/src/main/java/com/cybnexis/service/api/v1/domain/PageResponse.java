package com.cybnexis.service.api.v1.domain;

import java.util.List;

public record PageResponse<T>(List<T> items, Long nextCursor) {}
