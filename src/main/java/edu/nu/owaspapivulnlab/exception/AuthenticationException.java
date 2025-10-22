package edu.nu.owaspapivulnlab.exception;

/**
 * SECURITY FIX: Authentication exception for login and authentication errors
 * This provides secure error handling without exposing sensitive information
 */
public class AuthenticationException extends ApiException {
    
    public AuthenticationException(String message) {
        super(message, "AUTH_ERROR", 401);
    }
    
    public AuthenticationException(String message, Throwable cause) {
        super(message, "AUTH_ERROR", 401, cause);
    }
}
