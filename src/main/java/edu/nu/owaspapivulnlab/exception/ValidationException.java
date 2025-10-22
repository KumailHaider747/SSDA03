package edu.nu.owaspapivulnlab.exception;

/**
 * SECURITY FIX: Validation exception for input validation errors
 * This provides secure error handling for validation failures
 */
public class ValidationException extends ApiException {
    
    public ValidationException(String message) {
        super(message, "VALIDATION_ERROR", 400);
    }
    
    public ValidationException(String message, Throwable cause) {
        super(message, "VALIDATION_ERROR", 400, cause);
    }
}
