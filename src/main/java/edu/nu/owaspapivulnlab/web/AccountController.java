package edu.nu.owaspapivulnlab.web;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
import edu.nu.owaspapivulnlab.model.Account;
import edu.nu.owaspapivulnlab.model.AppUser;
import edu.nu.owaspapivulnlab.repo.AccountRepository;
import edu.nu.owaspapivulnlab.repo.AppUserRepository;
import edu.nu.owaspapivulnlab.exception.AuthorizationException;
import edu.nu.owaspapivulnlab.exception.ResourceNotFoundException;
import edu.nu.owaspapivulnlab.exception.ValidationException;
import edu.nu.owaspapivulnlab.validation.ValidTransferAmount;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/accounts")
public class AccountController {

    private final AccountRepository accounts;
    private final AppUserRepository users;

    public AccountController(AccountRepository accounts, AppUserRepository users) {
        this.accounts = accounts;
        this.users = users;
    }

    // SECURITY FIX: Resource ownership enforcement - users can only access their own accounts
    @GetMapping("/{id}/balance")
    public Double balance(@PathVariable Long id, Authentication auth) {
        // SECURITY FIX: Map authenticated user identity to userId
        AppUser currentUser = users.findByUsername(auth.getName())
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
        
        // SECURITY FIX: Validate ownership before processing request
        Account account = accounts.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Account not found"));
        if (!account.getOwnerUserId().equals(currentUser.getId())) {
            throw new AuthorizationException("Access denied: You can only access your own accounts");
        }
        
        return account.getBalance();
    }

    // SECURITY FIX: Resource ownership enforcement - users can only transfer from their own accounts
    @PostMapping("/{id}/transfer")
    public ResponseEntity<?> transfer(
            @PathVariable @NotNull Long id, 
            @RequestParam @ValidTransferAmount Double amount, 
            Authentication auth) {
        
        // SECURITY FIX: Additional validation for business logic
        if (amount == null) {
            throw new ValidationException("Transfer amount cannot be null");
        }
        
        // SECURITY FIX: Map authenticated user identity to userId
        AppUser currentUser = users.findByUsername(auth.getName())
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        // SECURITY FIX: Validate ownership before processing request
        Account account = accounts.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Account not found"));
        if (!account.getOwnerUserId().equals(currentUser.getId())) {
            throw new AuthorizationException("Access denied: You can only transfer from your own accounts");
        }

        // SECURITY FIX: Validate sufficient balance
        if (account.getBalance() < amount) {
            throw new ValidationException("Insufficient balance. Available: " + account.getBalance() + ", Required: " + amount);
        }

        // SECURITY FIX: Validate account balance won't go negative
        double newBalance = account.getBalance() - amount;
        if (newBalance < 0) {
            throw new ValidationException("Transfer would result in negative balance");
        }

        account.setBalance(newBalance);
        accounts.save(account);
        Map<String, Object> response = new HashMap<>();
        response.put("status", "ok");
        response.put("remaining", account.getBalance());
        response.put("transferred", amount);
        return ResponseEntity.ok(response);
    }

    // Safe-ish helper to view my accounts (still leaks more than needed)
    @GetMapping("/mine")
    public Object mine(Authentication auth) {
        AppUser me = users.findByUsername(auth != null ? auth.getName() : "anonymous").orElse(null);
        return me == null ? Collections.emptyList() : accounts.findByOwnerUserId(me.getId());
    }
}
