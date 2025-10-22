package edu.nu.owaspapivulnlab.validation;

import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;

/**
 * SECURITY FIX: Validator for passwords
 * Ensures passwords meet security requirements
 */
public class ValidPasswordValidator implements ConstraintValidator<ValidPassword, String> {
    
    private static final int MIN_LENGTH = 8;
    private static final int MAX_LENGTH = 128;
    
    @Override
    public void initialize(ValidPassword constraintAnnotation) {
        // No initialization needed
    }
    
    @Override
    public boolean isValid(String password, ConstraintValidatorContext context) {
        if (password == null || password.isEmpty()) {
            context.disableDefaultConstraintViolation();
            context.buildConstraintViolationWithTemplate("Password cannot be null or empty")
                    .addConstraintViolation();
            return false;
        }
        
        // SECURITY FIX: Validate length
        if (password.length() < MIN_LENGTH) {
            context.disableDefaultConstraintViolation();
            context.buildConstraintViolationWithTemplate("Password must be at least " + MIN_LENGTH + " characters")
                    .addConstraintViolation();
            return false;
        }
        
        if (password.length() > MAX_LENGTH) {
            context.disableDefaultConstraintViolation();
            context.buildConstraintViolationWithTemplate("Password cannot exceed " + MAX_LENGTH + " characters")
                    .addConstraintViolation();
            return false;
        }
        
        // SECURITY FIX: Check for at least one letter
        if (!password.matches(".*[a-zA-Z].*")) {
            context.disableDefaultConstraintViolation();
            context.buildConstraintViolationWithTemplate("Password must contain at least one letter")
                    .addConstraintViolation();
            return false;
        }
        
        // SECURITY FIX: Check for at least one number
        if (!password.matches(".*[0-9].*")) {
            context.disableDefaultConstraintViolation();
            context.buildConstraintViolationWithTemplate("Password must contain at least one number")
                    .addConstraintViolation();
            return false;
        }
        
        // SECURITY FIX: Check for common weak passwords
        String lowerPassword = password.toLowerCase();
        if (lowerPassword.equals("password") || lowerPassword.equals("123456") || 
            lowerPassword.equals("qwerty") || lowerPassword.equals("abc123")) {
            context.disableDefaultConstraintViolation();
            context.buildConstraintViolationWithTemplate("Password is too common, please choose a stronger password")
                    .addConstraintViolation();
            return false;
        }
        
        return true;
    }
}
