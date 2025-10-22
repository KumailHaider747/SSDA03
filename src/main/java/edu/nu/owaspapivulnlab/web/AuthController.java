package edu.nu.owaspapivulnlab.web;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import edu.nu.owaspapivulnlab.model.AppUser;
import edu.nu.owaspapivulnlab.repo.AppUserRepository;
import edu.nu.owaspapivulnlab.service.JwtService;
import edu.nu.owaspapivulnlab.service.PasswordService;
import edu.nu.owaspapivulnlab.exception.AuthenticationException;
import edu.nu.owaspapivulnlab.exception.ValidationException;
import edu.nu.owaspapivulnlab.validation.ValidUsername;
import edu.nu.owaspapivulnlab.validation.ValidPassword;

import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class AuthController {
    private final AppUserRepository users;
    private final JwtService jwt;
    private final PasswordService passwordService;

    public AuthController(AppUserRepository users, JwtService jwt, PasswordService passwordService) {
        this.users = users;
        this.jwt = jwt;
        this.passwordService = passwordService;
    }

    public static class LoginReq {
        @NotBlank(message = "Username is required")
        @Size(min = 3, max = 50, message = "Username must be between 3 and 50 characters")
        private String username;
        
        @NotBlank(message = "Password is required")
        @Size(min = 8, max = 128, message = "Password must be between 8 and 128 characters")
        private String password;

        public LoginReq() {}

        public LoginReq(String username, String password) {
            this.username = username;
            this.password = password;
        }

        public String username() { return username; }
        public String password() { return password; }

        public void setUsername(String username) { this.username = username; }
        public void setPassword(String password) { this.password = password; }
    }

    public static class TokenRes {
        private String token;

        public TokenRes() {}

        public TokenRes(String token) {
            this.token = token;
        }

        public String getToken() { return token; }
        public void setToken(String token) { this.token = token; }
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@Valid @RequestBody LoginReq req) {
        // SECURITY FIX: Additional input validation
        if (req == null) {
            throw new ValidationException("Login request cannot be null");
        }
        
        if (req.username() == null || req.username().trim().isEmpty()) {
            throw new ValidationException("Username is required");
        }
        
        if (req.password() == null || req.password().trim().isEmpty()) {
            throw new ValidationException("Password is required");
        }
        
        // SECURITY FIX: Validate username format
        String username = req.username().trim();
        if (username.length() < 3 || username.length() > 50) {
            throw new ValidationException("Username must be between 3 and 50 characters");
        }
        
        // SECURITY FIX: Validate password length
        String password = req.password();
        if (password.length() < 8 || password.length() > 128) {
            throw new ValidationException("Password must be between 8 and 128 characters");
        }
        
        // SECURITY FIX: Use BCrypt password verification instead of plaintext comparison
        // This prevents password exposure and provides secure authentication
        AppUser user = users.findByUsername(username).orElse(null);
        if (user != null && passwordService.verifyPassword(password, user.getPassword())) {
            Map<String, Object> claims = new HashMap<>();
            claims.put("role", user.getRole());
            claims.put("isAdmin", user.isAdmin()); // VULN: trusts client-side role later
            String token = jwt.issue(user.getUsername(), claims);
            return ResponseEntity.ok(new TokenRes(token));
        }

        // SECURITY FIX: Use custom exception for secure error handling
        throw new AuthenticationException("Invalid credentials");
    }
}
