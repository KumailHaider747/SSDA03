package edu.nu.owaspapivulnlab.validation;

import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;

/**
 * SECURITY FIX: Validator for usernames
 * Ensures usernames meet security requirements
 */
public class ValidUsernameValidator implements ConstraintValidator<ValidUsername, String> {
    
    private static final int MIN_LENGTH = 3;
    private static final int MAX_LENGTH = 50;
    private static final String USERNAME_PATTERN = "^[a-zA-Z0-9_]+$";
    
    @Override
    public void initialize(ValidUsername constraintAnnotation) {
        // No initialization needed
    }
    
    @Override
    public boolean isValid(String username, ConstraintValidatorContext context) {
        if (username == null || username.trim().isEmpty()) {
            context.disableDefaultConstraintViolation();
            context.buildConstraintViolationWithTemplate("Username cannot be null or empty")
                    .addConstraintViolation();
            return false;
        }
        
        String trimmedUsername = username.trim();
        
        // SECURITY FIX: Validate length
        if (trimmedUsername.length() < MIN_LENGTH) {
            context.disableDefaultConstraintViolation();
            context.buildConstraintViolationWithTemplate("Username must be at least " + MIN_LENGTH + " characters")
                    .addConstraintViolation();
            return false;
        }
        
        if (trimmedUsername.length() > MAX_LENGTH) {
            context.disableDefaultConstraintViolation();
            context.buildConstraintViolationWithTemplate("Username cannot exceed " + MAX_LENGTH + " characters")
                    .addConstraintViolation();
            return false;
        }
        
        // SECURITY FIX: Validate pattern (alphanumeric and underscores only)
        if (!trimmedUsername.matches(USERNAME_PATTERN)) {
            context.disableDefaultConstraintViolation();
            context.buildConstraintViolationWithTemplate("Username can only contain letters, numbers, and underscores")
                    .addConstraintViolation();
            return false;
        }
        
        // SECURITY FIX: Check for common attack patterns
        String lowerUsername = trimmedUsername.toLowerCase();
        if (lowerUsername.contains("admin") || lowerUsername.contains("root") || 
            lowerUsername.contains("system") || lowerUsername.contains("test")) {
            context.disableDefaultConstraintViolation();
            context.buildConstraintViolationWithTemplate("Username contains restricted words")
                    .addConstraintViolation();
            return false;
        }
        
        return true;
    }
}
