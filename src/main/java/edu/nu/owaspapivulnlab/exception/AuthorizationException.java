package edu.nu.owaspapivulnlab.exception;

/**
 * SECURITY FIX: Authorization exception for access control errors
 * This provides secure error handling for authorization failures
 */
public class AuthorizationException extends ApiException {
    
    public AuthorizationException(String message) {
        super(message, "AUTHZ_ERROR", 403);
    }
    
    public AuthorizationException(String message, Throwable cause) {
        super(message, "AUTHZ_ERROR", 403, cause);
    }
}
