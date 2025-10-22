package edu.nu.owaspapivulnlab.validation;

import jakarta.validation.Constraint;
import jakarta.validation.Payload;

import java.lang.annotation.*;

/**
 * SECURITY FIX: Custom validation annotation for transfer amounts
 * Ensures transfer amounts are positive and within reasonable limits
 */
@Documented
@Constraint(validatedBy = ValidTransferAmountValidator.class)
@Target({ElementType.FIELD, ElementType.PARAMETER})
@Retention(RetentionPolicy.RUNTIME)
public @interface ValidTransferAmount {
    String message() default "Transfer amount must be positive and less than 1,000,000";
    Class<?>[] groups() default {};
    Class<? extends Payload>[] payload() default {};
}
