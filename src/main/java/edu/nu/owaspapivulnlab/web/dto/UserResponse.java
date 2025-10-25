package edu.nu.owaspapivulnlab.web.dto;

/**
 * SECURITY FIX: DTO for user responses that excludes sensitive fields
 * This prevents excessive data exposure by only returning safe fields
 */
public class UserResponse {
    
    private Long id;
    private String username;
    private String email;
    private String role;
    private boolean isAdmin;
    
    // SECURITY FIX: No password field in response
    // Password should never be returned in API responses
    
    public UserResponse() {}
    
    public UserResponse(Long id, String username, String email, String role, boolean isAdmin) {
        this.id = id;
        this.username = username;
        this.email = email;
        this.role = role;
        this.isAdmin = isAdmin;
    }
    
    // Getters and setters
    public Long getId() {
        return id;
    }
    
    public void setId(Long id) {
        this.id = id;
    }
    
    public String getUsername() {
        return username;
    }
    
    public void setUsername(String username) {
        this.username = username;
    }
    
    public String getEmail() {
        return email;
    }
    
    public void setEmail(String email) {
        this.email = email;
    }
    
    public String getRole() {
        return role;
    }
    
    public void setRole(String role) {
        this.role = role;
    }
    
    public boolean isAdmin() {
        return isAdmin;
    }
    
    public void setAdmin(boolean admin) {
        isAdmin = admin;
    }
}
