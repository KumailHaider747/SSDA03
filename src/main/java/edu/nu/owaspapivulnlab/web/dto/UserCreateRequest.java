package edu.nu.owaspapivulnlab.web.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import edu.nu.owaspapivulnlab.validation.ValidUsername;
import edu.nu.owaspapivulnlab.validation.ValidPassword;

/**
 * SECURITY FIX: DTO for user creation that excludes sensitive fields
 * This prevents mass assignment vulnerabilities by only allowing safe fields
 */
public class UserCreateRequest {
    
    @NotBlank(message = "Username is required")
    @ValidUsername
    @Size(min = 3, max = 50, message = "Username must be between 3 and 50 characters")
    private String username;
    
    @NotBlank(message = "Password is required")
    @ValidPassword
    @Size(min = 8, max = 128, message = "Password must be between 8 and 128 characters")
    private String password;
    
    @Email(message = "Email must be a valid email address")
    @Size(max = 100, message = "Email cannot exceed 100 characters")
    private String email;
    
    // SECURITY FIX: No role, isAdmin, or other sensitive fields allowed
    // These fields are intentionally excluded to prevent mass assignment attacks
    
    public UserCreateRequest() {}
    
    public UserCreateRequest(String username, String password, String email) {
        this.username = username;
        this.password = password;
        this.email = email;
    }
    
    // Getters and setters
    public String getUsername() {
        return username;
    }
    
    public void setUsername(String username) {
        this.username = username;
    }
    
    public String getPassword() {
        return password;
    }
    
    public void setPassword(String password) {
        this.password = password;
    }
    
    public String getEmail() {
        return email;
    }
    
    public void setEmail(String email) {
        this.email = email;
    }
}
