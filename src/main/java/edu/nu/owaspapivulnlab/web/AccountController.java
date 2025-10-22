package edu.nu.owaspapivulnlab.web;

import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
import edu.nu.owaspapivulnlab.model.Account;
import edu.nu.owaspapivulnlab.model.AppUser;
import edu.nu.owaspapivulnlab.repo.AccountRepository;
import edu.nu.owaspapivulnlab.repo.AppUserRepository;
import edu.nu.owaspapivulnlab.exception.AuthorizationException;
import edu.nu.owaspapivulnlab.exception.ResourceNotFoundException;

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
    public ResponseEntity<?> transfer(@PathVariable Long id, @RequestParam Double amount, Authentication auth) {
        // SECURITY FIX: Map authenticated user identity to userId
        AppUser currentUser = users.findByUsername(auth.getName())
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
        
        // SECURITY FIX: Validate ownership before processing request
        Account account = accounts.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Account not found"));
        if (!account.getOwnerUserId().equals(currentUser.getId())) {
            throw new AuthorizationException("Access denied: You can only transfer from your own accounts");
        }
        
        account.setBalance(account.getBalance() - amount);
        accounts.save(account);
        Map<String, Object> response = new HashMap<>();
        response.put("status", "ok");
        response.put("remaining", account.getBalance());
        return ResponseEntity.ok(response);
    }

    // Safe-ish helper to view my accounts (still leaks more than needed)
    @GetMapping("/mine")
    public Object mine(Authentication auth) {
        AppUser me = users.findByUsername(auth != null ? auth.getName() : "anonymous").orElse(null);
        return me == null ? Collections.emptyList() : accounts.findByOwnerUserId(me.getId());
    }
}
