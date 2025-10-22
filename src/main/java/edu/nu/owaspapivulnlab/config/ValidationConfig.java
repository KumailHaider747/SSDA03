package edu.nu.owaspapivulnlab.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.validation.beanvalidation.MethodValidationPostProcessor;

/**
 * Configuration for validation to ensure all incoming data is properly validated.
 * This helps prevent mass assignment and other data-related vulnerabilities.
 */
@Configuration
public class ValidationConfig {

    /**
     * Enables method-level validation for all controllers.
     * This ensures @Valid annotations work properly on method parameters.
     */
    @Bean
    public MethodValidationPostProcessor methodValidationPostProcessor() {
        return new MethodValidationPostProcessor();
    }
}
