package edu.nu.owaspapivulnlab.web.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.Size;

/**
 * SECURITY FIX: DTO for user updates that excludes sensitive fields
 * This prevents mass assignment vulnerabilities by only allowing safe fields to be updated
 */
public class UserUpdateRequest {
    
    @Size(min = 8, max = 128, message = "Password must be between 8 and 128 characters")
    private String password;
    
    @Email(message = "Email must be a valid email address")
    @Size(max = 100, message = "Email cannot exceed 100 characters")
    private String email;
    
    // SECURITY FIX: No username, role, isAdmin, or other sensitive fields allowed
    // These fields are intentionally excluded to prevent mass assignment attacks
    // Username should not be changeable after account creation
    // Role and admin status should only be changed by administrators
    
    public UserUpdateRequest() {}
    
    public UserUpdateRequest(String password, String email) {
        this.password = password;
        this.email = email;
    }
    
    // Getters and setters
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
