package edu.nu.owaspapivulnlab.web;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
import edu.nu.owaspapivulnlab.model.AppUser;
import edu.nu.owaspapivulnlab.repo.AppUserRepository;
import edu.nu.owaspapivulnlab.exception.AuthorizationException;
import edu.nu.owaspapivulnlab.exception.ResourceNotFoundException;
import edu.nu.owaspapivulnlab.exception.ValidationException;
import edu.nu.owaspapivulnlab.validation.ValidUsername;
import edu.nu.owaspapivulnlab.validation.ValidPassword;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/users")
public class UserController {
    private final AppUserRepository users;

    public UserController(AppUserRepository users) {
        this.users = users;
    }

    // SECURITY FIX: Resource ownership enforcement - users can only access their own profile
    @GetMapping("/{id}")
    public AppUser get(@PathVariable @NotNull @Positive Long id, Authentication auth) {
        // SECURITY FIX: Validate input parameters
        if (id == null || id <= 0) {
            throw new ValidationException("User ID must be a positive number");
        }
        
        // SECURITY FIX: Map authenticated user identity to userId
        AppUser currentUser = users.findByUsername(auth.getName())
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        // SECURITY FIX: Validate ownership before processing request
        if (!id.equals(currentUser.getId())) {
            throw new AuthorizationException("Access denied: You can only access your own profile");
        }

        return users.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
    }

    // SECURITY FIX: Input validation for user creation with proper validation
    @PostMapping
    public AppUser create(@Valid @RequestBody AppUser body) {
        // SECURITY FIX: Additional validation for business logic
        if (body == null) {
            throw new ValidationException("User data cannot be null");
        }
        
        // SECURITY FIX: Validate username format
        if (body.getUsername() == null || body.getUsername().trim().isEmpty()) {
            throw new ValidationException("Username is required");
        }
        
        // SECURITY FIX: Validate password strength
        if (body.getPassword() == null || body.getPassword().trim().isEmpty()) {
            throw new ValidationException("Password is required");
        }
        
        // SECURITY FIX: Check for duplicate username
        if (users.findByUsername(body.getUsername()).isPresent()) {
            throw new ValidationException("Username already exists");
        }
        
        // SECURITY FIX: Set default role to prevent privilege escalation
        body.setRole("USER");
        body.setAdmin(false);
        
        return users.save(body);
    }

    // SECURITY FIX: Input validation for search with length and pattern validation
    @GetMapping("/search")
    public List<AppUser> search(@RequestParam String q) {
        // SECURITY FIX: Validate search query
        if (q == null || q.trim().isEmpty()) {
            throw new ValidationException("Search query cannot be empty");
        }
        
        // SECURITY FIX: Limit search query length to prevent abuse
        if (q.length() > 100) {
            throw new ValidationException("Search query too long (max 100 characters)");
        }
        
        // SECURITY FIX: Validate search pattern (alphanumeric and spaces only)
        if (!q.matches("^[a-zA-Z0-9\\s]+$")) {
            throw new ValidationException("Search query contains invalid characters");
        }
        
        // SECURITY FIX: Prevent SQL injection patterns
        String lowerQuery = q.toLowerCase();
        if (lowerQuery.contains("'") || lowerQuery.contains("\"") || 
            lowerQuery.contains(";") || lowerQuery.contains("--") ||
            lowerQuery.contains("/*") || lowerQuery.contains("*/")) {
            throw new ValidationException("Search query contains potentially dangerous characters");
        }
        
        return users.search(q.trim());
    }

    // VULNERABILITY(API3: Excessive Data Exposure) - returns all users including sensitive fields
    @GetMapping
    public List<AppUser> list() {
        return users.findAll();
    }

    // SECURITY FIX: Resource ownership enforcement - users can only delete their own profile
    @DeleteMapping("/{id}")
    public ResponseEntity<?> delete(@PathVariable @NotNull @Positive Long id, Authentication auth) {
        // SECURITY FIX: Validate input parameters
        if (id == null || id <= 0) {
            throw new ValidationException("User ID must be a positive number");
        }
        
        // SECURITY FIX: Map authenticated user identity to userId
        AppUser currentUser = users.findByUsername(auth.getName())
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        // SECURITY FIX: Validate ownership before processing request
        if (!id.equals(currentUser.getId())) {
            throw new AuthorizationException("Access denied: You can only delete your own profile");
        }

        // SECURITY FIX: Check if user exists before deletion
        if (!users.existsById(id)) {
            throw new ResourceNotFoundException("User not found");
        }

        users.deleteById(id);
        Map<String, String> response = new HashMap<>();
        response.put("status", "deleted");
        response.put("message", "User account deleted successfully");
        return ResponseEntity.ok(response);
    }
}
