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
import edu.nu.owaspapivulnlab.web.dto.UserCreateRequest;
import edu.nu.owaspapivulnlab.web.dto.UserUpdateRequest;
import edu.nu.owaspapivulnlab.web.dto.UserResponse;
import edu.nu.owaspapivulnlab.service.PasswordService;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/users")
public class UserController {
    private final AppUserRepository users;
    private final PasswordService passwordService;

    public UserController(AppUserRepository users, PasswordService passwordService) {
        this.users = users;
        this.passwordService = passwordService;
    }

    // SECURITY FIX: Resource ownership enforcement - users can only access their own profile
    @GetMapping("/{id}")
    public UserResponse get(@PathVariable @NotNull @Positive Long id, Authentication auth) {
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

        AppUser user = users.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
        
        // SECURITY FIX: Convert to response DTO to prevent excessive data exposure
        return convertToUserResponse(user);
    }

    // SECURITY FIX: Input validation for user creation with proper validation and mass assignment prevention
    @PostMapping
    public UserResponse create(@Valid @RequestBody UserCreateRequest request) {
        // SECURITY FIX: Additional validation for business logic
        if (request == null) {
            throw new ValidationException("User data cannot be null");
        }
        
        // SECURITY FIX: Validate username format
        if (request.getUsername() == null || request.getUsername().trim().isEmpty()) {
            throw new ValidationException("Username is required");
        }
        
        // SECURITY FIX: Validate password strength
        if (request.getPassword() == null || request.getPassword().trim().isEmpty()) {
            throw new ValidationException("Password is required");
        }
        
        // SECURITY FIX: Check for duplicate username
        if (users.findByUsername(request.getUsername()).isPresent()) {
            throw new ValidationException("Username already exists");
        }
        
        // SECURITY FIX: Create user entity with safe defaults - prevent mass assignment
        AppUser user = new AppUser();
        user.setUsername(request.getUsername().trim());
        user.setEmail(request.getEmail());
        
        // SECURITY FIX: Hash password using BCrypt
        user.setPassword(passwordService.hashPassword(request.getPassword()));
        
        // SECURITY FIX: Set default role and admin status - prevent privilege escalation
        user.setRole("USER");
        user.setAdmin(false);
        
        AppUser savedUser = users.save(user);
        
        // SECURITY FIX: Return response DTO to prevent excessive data exposure
        return convertToUserResponse(savedUser);
    }

    // SECURITY FIX: Input validation for search with length and pattern validation
    @GetMapping("/search")
    public List<UserResponse> search(@RequestParam String q) {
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
        
        List<AppUser> searchResults = users.search(q.trim());
        
        // SECURITY FIX: Convert to response DTOs to prevent excessive data exposure
        return searchResults.stream()
                .map(this::convertToUserResponse)
                .collect(Collectors.toList());
    }

    // SECURITY FIX: Return user list with response DTOs to prevent excessive data exposure
    @GetMapping
    public List<UserResponse> list() {
        List<AppUser> allUsers = users.findAll();
        
        // SECURITY FIX: Convert to response DTOs to prevent excessive data exposure
        return allUsers.stream()
                .map(this::convertToUserResponse)
                .collect(Collectors.toList());
    }
    
    // SECURITY FIX: Add user update endpoint with mass assignment prevention
    @PutMapping("/{id}")
    public UserResponse update(@PathVariable @NotNull @Positive Long id, 
                              @Valid @RequestBody UserUpdateRequest request, 
                              Authentication auth) {
        // SECURITY FIX: Validate input parameters
        if (id == null || id <= 0) {
            throw new ValidationException("User ID must be a positive number");
        }
        
        if (request == null) {
            throw new ValidationException("Update data cannot be null");
        }
        
        // SECURITY FIX: Map authenticated user identity to userId
        AppUser currentUser = users.findByUsername(auth.getName())
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        // SECURITY FIX: Validate ownership before processing request
        if (!id.equals(currentUser.getId())) {
            throw new AuthorizationException("Access denied: You can only update your own profile");
        }
        
        // SECURITY FIX: Get existing user
        AppUser user = users.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
        
        // SECURITY FIX: Update only allowed fields - prevent mass assignment
        if (request.getEmail() != null && !request.getEmail().trim().isEmpty()) {
            user.setEmail(request.getEmail().trim());
        }
        
        if (request.getPassword() != null && !request.getPassword().trim().isEmpty()) {
            // SECURITY FIX: Hash new password using BCrypt
            user.setPassword(passwordService.hashPassword(request.getPassword()));
        }
        
        // SECURITY FIX: Username, role, and admin status cannot be changed via this endpoint
        // These should only be changed by administrators or through separate admin endpoints
        
        AppUser updatedUser = users.save(user);
        
        // SECURITY FIX: Return response DTO to prevent excessive data exposure
        return convertToUserResponse(updatedUser);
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
    
    /**
     * SECURITY FIX: Helper method to convert AppUser entity to UserResponse DTO
     * This prevents excessive data exposure by only including safe fields
     */
    private UserResponse convertToUserResponse(AppUser user) {
        return new UserResponse(
            user.getId(),
            user.getUsername(),
            user.getEmail(),
            user.getRole(),
            user.isAdmin()
        );
    }
}
