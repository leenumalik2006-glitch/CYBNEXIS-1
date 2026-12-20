package com.cybnexis.service.api.v1.error;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.ConstraintViolationException;
import com.cybnexis.service.auth.SecurityAuditHook;
import com.cybnexis.service.organization.OrganizationContextUnavailableException;
import org.slf4j.MDC;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.servlet.resource.NoResourceFoundException;

import java.time.Instant;
import java.util.List;

@RestControllerAdvice
public class GlobalExceptionHandler {

    private final SecurityAuditHook securityAuditHook;

    public GlobalExceptionHandler(SecurityAuditHook securityAuditHook) {
        this.securityAuditHook = securityAuditHook;
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ApiErrorResponse> validation(MethodArgumentNotValidException ex,
                                                        HttpServletRequest request) {
        List<ApiError.FieldError> details = ex.getBindingResult().getFieldErrors().stream()
                .map(error -> new ApiError.FieldError(error.getField(), errorCode(error),
                        "Invalid value"))
                .toList();
        return response(HttpStatus.BAD_REQUEST, "VALIDATION_ERROR",
                "The request contains invalid values.", details);
    }

    @ExceptionHandler(ConstraintViolationException.class)
    public ResponseEntity<ApiErrorResponse> constraint(ConstraintViolationException ex,
                                                        HttpServletRequest request) {
        List<ApiError.FieldError> details = ex.getConstraintViolations().stream()
                .map(v -> new ApiError.FieldError(v.getPropertyPath().toString(),
                        "INVALID_VALUE", "Invalid value"))
                .toList();
        return response(HttpStatus.BAD_REQUEST, "VALIDATION_ERROR",
                "The request contains invalid values.", details);
    }

    @ExceptionHandler({
            HttpMessageNotReadableException.class,
            MethodArgumentTypeMismatchException.class,
            IllegalArgumentException.class
    })
    public ResponseEntity<ApiErrorResponse> badRequest(Exception ex) {
        return response(HttpStatus.BAD_REQUEST, "INVALID_REQUEST",
                "The request is invalid.", List.of());
    }

    @ExceptionHandler(NoResourceFoundException.class)
    public ResponseEntity<ApiErrorResponse> notFound(NoResourceFoundException ex) {
        return response(HttpStatus.NOT_FOUND, "NOT_FOUND",
                "The requested resource was not found.", List.of());
    }

    @ExceptionHandler(ResourceNotFoundException.class)
    public ResponseEntity<ApiErrorResponse> resourceNotFound(ResourceNotFoundException ex) {
        return response(HttpStatus.NOT_FOUND, "NOT_FOUND",
                "The requested resource was not found.", List.of());
    }

    @ExceptionHandler(InvalidStateException.class)
    public ResponseEntity<ApiErrorResponse> invalidState(InvalidStateException ex) {
        return response(HttpStatus.CONFLICT, "INVALID_STATE",
                "The resource is not in a valid state for this operation.", List.of());
    }

    @ExceptionHandler(OrganizationContextUnavailableException.class)
    public ResponseEntity<ApiErrorResponse> organizationContextUnavailable(
            OrganizationContextUnavailableException ex) {
        return response(HttpStatus.SERVICE_UNAVAILABLE, "ORGANIZATION_CONTEXT_UNAVAILABLE",
                "The service cannot process this request at this time.", List.of());
    }

    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<ApiErrorResponse> accessDenied(AccessDeniedException ex,
                                                         HttpServletRequest request) {
        securityAuditHook.record("FORBIDDEN", request);
        return response(HttpStatus.FORBIDDEN, "FORBIDDEN",
                "The authenticated identity is not permitted to access this resource.",
                List.of());
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<ApiErrorResponse> unexpected(Exception ex) {
        return response(HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR",
                "The request could not be completed.", List.of());
    }

    private String errorCode(FieldError error) {
        return error.isBindingFailure() ? "INVALID_FORMAT" : "INVALID_VALUE";
    }

    private ResponseEntity<ApiErrorResponse> response(HttpStatus status,
                                                       String code,
                                                       String message,
                                                       List<ApiError.FieldError> details) {
        String correlationId = MDC.get(CorrelationIdFilter.MDC_KEY);
        ApiError error = new ApiError(code, message, correlationId,
                Instant.now(), details);
        return ResponseEntity.status(status).body(new ApiErrorResponse(error));
    }
}
