package edu.nu.owaspapivulnlab.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.PositiveOrZero;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * Data Transfer Object for creating new accounts.
 * Excludes sensitive fields like ownerUserId to prevent mass assignment vulnerabilities.
 * The ownerUserId will be set server-side based on the authenticated user.
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class AccountCreateDto {
    @NotBlank(message = "IBAN is required")
    private String iban;
    
    @NotNull(message = "Initial balance is required")
    @PositiveOrZero(message = "Initial balance must be zero or positive")
    private Double balance;
    
    // Note: ownerUserId is intentionally excluded to prevent mass assignment
    // It will be set server-side based on the authenticated user
}
