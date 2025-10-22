package edu.nu.owaspapivulnlab.validation;

import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;

/**
 * SECURITY FIX: Validator for transfer amounts
 * Ensures amounts are positive, not zero, and within reasonable limits
 */
public class ValidTransferAmountValidator implements ConstraintValidator<ValidTransferAmount, Double> {
    
    private static final double MAX_TRANSFER_AMOUNT = 1_000_000.0;
    private static final double MIN_TRANSFER_AMOUNT = 0.01;
    
    @Override
    public void initialize(ValidTransferAmount constraintAnnotation) {
        // No initialization needed
    }
    
    @Override
    public boolean isValid(Double amount, ConstraintValidatorContext context) {
        if (amount == null) {
            return false;
        }
        
        // SECURITY FIX: Validate amount is positive and within reasonable limits
        if (amount <= 0) {
            context.disableDefaultConstraintViolation();
            context.buildConstraintViolationWithTemplate("Transfer amount must be positive")
                    .addConstraintViolation();
            return false;
        }
        
        if (amount < MIN_TRANSFER_AMOUNT) {
            context.disableDefaultConstraintViolation();
            context.buildConstraintViolationWithTemplate("Transfer amount must be at least " + MIN_TRANSFER_AMOUNT)
                    .addConstraintViolation();
            return false;
        }
        
        if (amount > MAX_TRANSFER_AMOUNT) {
            context.disableDefaultConstraintViolation();
            context.buildConstraintViolationWithTemplate("Transfer amount cannot exceed " + MAX_TRANSFER_AMOUNT)
                    .addConstraintViolation();
            return false;
        }
        
        // SECURITY FIX: Check for NaN or Infinity values
        if (Double.isNaN(amount) || Double.isInfinite(amount)) {
            context.disableDefaultConstraintViolation();
            context.buildConstraintViolationWithTemplate("Transfer amount must be a valid number")
                    .addConstraintViolation();
            return false;
        }
        
        return true;
    }
}
