package edu.nu.owaspapivulnlab.web;

import edu.nu.owaspapivulnlab.exception.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.context.request.WebRequest;

import java.util.HashMap;
import java.util.Map;

/**
 * SECURITY FIX: Global error handler with secure error responses and logging
 * This prevents information leakage while providing proper error tracking
 */
@ControllerAdvice
public class GlobalErrorHandler {
    
    private static final Logger logger = LoggerFactory.getLogger(GlobalErrorHandler.class);

    /**
     * SECURITY FIX: Handle custom API exceptions with secure error responses
     */
    @ExceptionHandler(ApiException.class)
    public ResponseEntity<?> handleApiException(ApiException e, WebRequest request) {
        // SECURITY FIX: Log detailed error information server-side for debugging
        logger.error("API Exception occurred: {} - {} - Request: {}", 
                e.getErrorCode(), e.getMessage(), request.getDescription(false), e);
        
        Map<String, Object> errorResponse = new HashMap<>();
        errorResponse.put("error", e.getErrorCode());
        errorResponse.put("message", e.getMessage());
        errorResponse.put("timestamp", System.currentTimeMillis());
        
        return ResponseEntity.status(e.getHttpStatus()).body(errorResponse);
    }

    /**
     * SECURITY FIX: Handle authentication exceptions
     */
    @ExceptionHandler(AuthenticationException.class)
    public ResponseEntity<?> handleAuthenticationException(AuthenticationException e, WebRequest request) {
        logger.warn("Authentication failed: {} - Request: {}", e.getMessage(), request.getDescription(false));
        
        Map<String, Object> errorResponse = new HashMap<>();
        errorResponse.put("error", "Authentication failed");
        errorResponse.put("message", "Invalid credentials");
        errorResponse.put("timestamp", System.currentTimeMillis());
        
        return ResponseEntity.status(401).body(errorResponse);
    }

    /**
     * SECURITY FIX: Handle authorization exceptions
     */
    @ExceptionHandler(AuthorizationException.class)
    public ResponseEntity<?> handleAuthorizationException(AuthorizationException e, WebRequest request) {
        logger.warn("Authorization failed: {} - Request: {}", e.getMessage(), request.getDescription(false));
        
        Map<String, Object> errorResponse = new HashMap<>();
        errorResponse.put("error", "Access denied");
        errorResponse.put("message", "You do not have permission to access this resource");
        errorResponse.put("timestamp", System.currentTimeMillis());
        
        return ResponseEntity.status(403).body(errorResponse);
    }

    /**
     * SECURITY FIX: Handle resource not found exceptions
     */
    @ExceptionHandler(ResourceNotFoundException.class)
    public ResponseEntity<?> handleResourceNotFoundException(ResourceNotFoundException e, WebRequest request) {
        logger.info("Resource not found: {} - Request: {}", e.getMessage(), request.getDescription(false));
        
        Map<String, Object> errorResponse = new HashMap<>();
        errorResponse.put("error", "Resource not found");
        errorResponse.put("message", "The requested resource was not found");
        errorResponse.put("timestamp", System.currentTimeMillis());
        
        return ResponseEntity.status(404).body(errorResponse);
    }

    /**
     * SECURITY FIX: Handle validation exceptions
     */
    @ExceptionHandler(ValidationException.class)
    public ResponseEntity<?> handleValidationException(ValidationException e, WebRequest request) {
        logger.info("Validation failed: {} - Request: {}", e.getMessage(), request.getDescription(false));
        
        Map<String, Object> errorResponse = new HashMap<>();
        errorResponse.put("error", "Validation failed");
        errorResponse.put("message", e.getMessage());
        errorResponse.put("timestamp", System.currentTimeMillis());
        
        return ResponseEntity.status(400).body(errorResponse);
    }

    /**
     * SECURITY FIX: Handle Spring Security access denied exceptions
     */
    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<?> handleAccessDeniedException(AccessDeniedException e, WebRequest request) {
        logger.warn("Access denied: {} - Request: {}", e.getMessage(), request.getDescription(false));
        
        Map<String, Object> errorResponse = new HashMap<>();
        errorResponse.put("error", "Access denied");
        errorResponse.put("message", "You do not have permission to access this resource");
        errorResponse.put("timestamp", System.currentTimeMillis());
        
        return ResponseEntity.status(403).body(errorResponse);
    }

    /**
     * SECURITY FIX: Handle validation errors from Spring
     */
    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<?> handleValidationException(MethodArgumentNotValidException e, WebRequest request) {
        logger.info("Validation error: {} - Request: {}", e.getMessage(), request.getDescription(false));
        
        Map<String, Object> errorResponse = new HashMap<>();
        errorResponse.put("error", "Validation failed");
        errorResponse.put("message", "Invalid input data");
        errorResponse.put("timestamp", System.currentTimeMillis());
        
        return ResponseEntity.status(400).body(errorResponse);
    }

    /**
     * SECURITY FIX: Handle database access exceptions
     */
    @ExceptionHandler(DataAccessException.class)
    public ResponseEntity<?> handleDataAccessException(DataAccessException e, WebRequest request) {
        // SECURITY FIX: Log detailed error server-side but don't expose to client
        logger.error("Database error occurred: {} - Request: {}", e.getMessage(), request.getDescription(false), e);
        
        Map<String, Object> errorResponse = new HashMap<>();
        errorResponse.put("error", "Database error");
        errorResponse.put("message", "An internal error occurred");
        errorResponse.put("timestamp", System.currentTimeMillis());
        
        return ResponseEntity.status(500).body(errorResponse);
    }

    /**
     * SECURITY FIX: Handle all other exceptions with generic error response
     */
    @ExceptionHandler(Exception.class)
    public ResponseEntity<?> handleGenericException(Exception e, WebRequest request) {
        // SECURITY FIX: Log detailed error server-side but don't expose to client
        logger.error("Unexpected error occurred: {} - Request: {}", e.getMessage(), request.getDescription(false), e);
        
        Map<String, Object> errorResponse = new HashMap<>();
        errorResponse.put("error", "Internal server error");
        errorResponse.put("message", "An unexpected error occurred");
        errorResponse.put("timestamp", System.currentTimeMillis());
        
        return ResponseEntity.status(500).body(errorResponse);
    }
}
