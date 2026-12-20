package com.cybnexis.integration;

public class CentralApiException extends Exception {

    private final String code;
    private final Integer httpStatus;

    public CentralApiException(String code, String message) {
        super(message);
        this.code = code;
        this.httpStatus = null;
    }

    public CentralApiException(String code, String message, Integer httpStatus) {
        super(message);
        this.code = code;
        this.httpStatus = httpStatus;
    }

    public CentralApiException(String code, String message,
                               Integer httpStatus, Throwable cause) {
        super(message, cause);
        this.code = code;
        this.httpStatus = httpStatus;
    }

    public String getCode() {
        return code;
    }

    public Integer getHttpStatus() {
        return httpStatus;
    }
}
