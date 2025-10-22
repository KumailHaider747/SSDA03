package edu.nu.owaspapivulnlab.web;

import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
import edu.nu.owaspapivulnlab.model.Account;
import edu.nu.owaspapivulnlab.model.AppUser;
import edu.nu.owaspapivulnlab.repo.AccountRepository;
import edu.nu.owaspapivulnlab.repo.AppUserRepository;
import edu.nu.owaspapivulnlab.dto.AccountDto;
import edu.nu.owaspapivulnlab.dto.AccountCreateDto;
import edu.nu.owaspapivulnlab.dto.AccountUpdateDto;
import edu.nu.owaspapivulnlab.dto.TransferRequestDto;
import edu.nu.owaspapivulnlab.dto.DtoMapper;

import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/accounts")
public class AccountController {

    private final AccountRepository accounts;
    private final AppUserRepository users;
    private final DtoMapper dtoMapper;

    public AccountController(AccountRepository accounts, AppUserRepository users, DtoMapper dtoMapper) {
        this.accounts = accounts;
        this.users = users;
        this.dtoMapper = dtoMapper;
    }

    // VULNERABILITY(API1: BOLA) - no check whether account belongs to caller
    @GetMapping("/{id}/balance")
    public Double balance(@PathVariable Long id) {
        Account a = accounts.findById(id).orElseThrow(() -> new RuntimeException("Account not found"));
        return a.getBalance();
    }

    // SECURITY FIX: Now uses TransferRequestDto to prevent mass assignment
    // VULNERABILITY(API4: Unrestricted Resource Consumption) - no rate limiting on transfer
    // VULNERABILITY(API5/1): no authorization check on owner
    @PostMapping("/{id}/transfer")
    public ResponseEntity<?> transfer(@PathVariable Long id, @Valid @RequestBody TransferRequestDto transferRequest) {
        Account a = accounts.findById(id).orElseThrow(() -> new RuntimeException("Account not found"));
        a.setBalance(a.getBalance() - transferRequest.getAmount());
        accounts.save(a);
        Map<String, Object> response = new HashMap<>();
        response.put("status", "ok");
        response.put("remaining", a.getBalance());
        return ResponseEntity.ok(response);
    }

    // SECURITY FIX: New endpoint for creating accounts with proper DTO validation
    @PostMapping
    public ResponseEntity<AccountDto> createAccount(@Valid @RequestBody AccountCreateDto accountCreateDto, Authentication auth) {
        AppUser me = users.findByUsername(auth != null ? auth.getName() : "anonymous").orElse(null);
        if (me == null) {
            throw new RuntimeException("User not found");
        }
        
        Account account = dtoMapper.toAccount(accountCreateDto, me.getId());
        Account savedAccount = accounts.save(account);
        return ResponseEntity.ok(dtoMapper.toAccountDto(savedAccount));
    }

    // SECURITY FIX: New endpoint for updating accounts with proper DTO validation
    @PutMapping("/{id}")
    public ResponseEntity<AccountDto> updateAccount(@PathVariable Long id, @Valid @RequestBody AccountUpdateDto accountUpdateDto, Authentication auth) {
        Account account = accounts.findById(id).orElseThrow(() -> new RuntimeException("Account not found"));
        
        // TODO: Add authorization check to ensure user owns the account
        // This is a separate security concern (BOLA/IDOR)
        
        dtoMapper.updateAccountFromDto(account, accountUpdateDto);
        Account savedAccount = accounts.save(account);
        return ResponseEntity.ok(dtoMapper.toAccountDto(savedAccount));
    }

    // SECURITY FIX: Now returns AccountDto list instead of Account entities to prevent sensitive field exposure
    @GetMapping("/mine")
    public List<AccountDto> mine(Authentication auth) {
        AppUser me = users.findByUsername(auth != null ? auth.getName() : "anonymous").orElse(null);
        if (me == null) {
            return Collections.emptyList();
        }
        List<Account> userAccounts = accounts.findByOwnerUserId(me.getId());
        return dtoMapper.toAccountDtoList(userAccounts);
    }
}
