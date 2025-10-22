package edu.nu.owaspapivulnlab.dto;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * Data Transfer Object for AppUser that excludes sensitive fields.
 * This prevents exposure of password, role, and isAdmin fields in API responses.
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class UserDto {
    private Long id;
    private String username;
    private String email;
    
    // Note: password, role, and isAdmin are intentionally excluded for security
}
