package edu.nu.owaspapivulnlab.exception;

/**
 * SECURITY FIX: Base API exception class for consistent error handling
 * This provides a foundation for all custom exceptions in the application
 */
public abstract class ApiException extends RuntimeException {
    
    private final String errorCode;
    private final int httpStatus;
    
    public ApiException(String message, String errorCode, int httpStatus) {
        super(message);
        this.errorCode = errorCode;
        this.httpStatus = httpStatus;
    }
    
    public ApiException(String message, String errorCode, int httpStatus, Throwable cause) {
        super(message, cause);
        this.errorCode = errorCode;
        this.httpStatus = httpStatus;
    }
    
    public String getErrorCode() {
        return errorCode;
    }
    
    public int getHttpStatus() {
        return httpStatus;
    }
}
