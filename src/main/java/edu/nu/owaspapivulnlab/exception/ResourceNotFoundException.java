package edu.nu.owaspapivulnlab.exception;

/**
 * SECURITY FIX: Resource not found exception for missing resources
 * This provides secure error handling for resource access errors
 */
public class ResourceNotFoundException extends ApiException {
    
    public ResourceNotFoundException(String message) {
        super(message, "RESOURCE_NOT_FOUND", 404);
    }
    
    public ResourceNotFoundException(String message, Throwable cause) {
        super(message, "RESOURCE_NOT_FOUND", 404, cause);
    }
}
