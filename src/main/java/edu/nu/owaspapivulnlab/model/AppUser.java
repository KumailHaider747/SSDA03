package edu.nu.owaspapivulnlab.model;

import jakarta.persistence.*;
import jakarta.validation.constraints.*;
import lombok.*;
import edu.nu.owaspapivulnlab.validation.ValidUsername;
import edu.nu.owaspapivulnlab.validation.ValidPassword;

@Entity @Data @NoArgsConstructor @AllArgsConstructor @Builder
public class AppUser {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @NotBlank(message = "Username is required")
    @ValidUsername
    @Size(min = 3, max = 50, message = "Username must be between 3 and 50 characters")
    private String username;

    // SECURITY FIX: Password field now stores BCrypt hashed passwords instead of plaintext
    // This prevents password exposure and provides secure password storage
    @NotBlank(message = "Password is required")
    @ValidPassword
    @Size(min = 8, max = 128, message = "Password must be between 8 and 128 characters")
    private String password;

    // VULNERABILITY(API6: Mass Assignment): role and isAdmin are bindable via incoming JSON
    private String role;   // e.g., "USER" or "ADMIN"
    private boolean isAdmin;

    @Email(message = "Email must be a valid email address")
    @Size(max = 100, message = "Email cannot exceed 100 characters")
    private String email;
}
