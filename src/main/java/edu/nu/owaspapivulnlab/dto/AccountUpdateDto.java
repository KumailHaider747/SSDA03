package edu.nu.owaspapivulnlab.dto;

import jakarta.validation.constraints.NotBlank;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * Data Transfer Object for updating account information.
 * Excludes sensitive fields like id, ownerUserId to prevent mass assignment vulnerabilities.
 * Only allows updating non-sensitive fields like IBAN.
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class AccountUpdateDto {
    @NotBlank(message = "IBAN is required")
    private String iban;
    
    // Note: id, ownerUserId, and balance are intentionally excluded to prevent mass assignment
    // These fields should only be modified through specific, controlled operations
}
