package edu.nu.owaspapivulnlab.validation;

import jakarta.validation.Constraint;
import jakarta.validation.Payload;

import java.lang.annotation.*;

/**
 * SECURITY FIX: Custom validation annotation for usernames
 * Ensures usernames meet security requirements
 */
@Documented
@Constraint(validatedBy = ValidUsernameValidator.class)
@Target({ElementType.FIELD, ElementType.PARAMETER})
@Retention(RetentionPolicy.RUNTIME)
public @interface ValidUsername {
    String message() default "Username must be 3-50 characters, alphanumeric and underscores only";
    Class<?>[] groups() default {};
    Class<? extends Payload>[] payload() default {};
}
