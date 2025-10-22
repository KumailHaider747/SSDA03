package edu.nu.owaspapivulnlab.web;

import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import edu.nu.owaspapivulnlab.model.AppUser;
import edu.nu.owaspapivulnlab.repo.AppUserRepository;
import edu.nu.owaspapivulnlab.dto.UserDto;
import edu.nu.owaspapivulnlab.dto.UserCreateDto;
import edu.nu.owaspapivulnlab.dto.DtoMapper;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/users")
public class UserController {
    private final AppUserRepository users;
    private final DtoMapper dtoMapper;

    public UserController(AppUserRepository users, DtoMapper dtoMapper) {
        this.users = users;
        this.dtoMapper = dtoMapper;
    }

    // VULNERABILITY(API1: BOLA/IDOR) - no ownership check, any authenticated OR anonymous GET (due to SecurityConfig) can fetch any user
    // SECURITY FIX: Now returns UserDto instead of AppUser to prevent sensitive field exposure
    @GetMapping("/{id}")
    public UserDto get(@PathVariable Long id) {
        AppUser user = users.findById(id).orElseThrow(() -> new RuntimeException("User not found"));
        return dtoMapper.toUserDto(user);
    }

    // SECURITY FIX: Now uses UserCreateDto to prevent mass assignment of role/isAdmin
    @PostMapping
    public UserDto create(@Valid @RequestBody UserCreateDto userCreateDto) {
        AppUser user = dtoMapper.toAppUser(userCreateDto);
        AppUser savedUser = users.save(user);
        return dtoMapper.toUserDto(savedUser);
    }

    // VULNERABILITY(API9: Improper Inventory + API8 Injection style): naive 'search' that can be abused for enumeration
    // SECURITY FIX: Now returns UserDto list instead of AppUser list to prevent sensitive field exposure
    @GetMapping("/search")
    public List<UserDto> search(@RequestParam String q) {
        List<AppUser> users = this.users.search(q);
        return dtoMapper.toUserDtoList(users);
    }

    // SECURITY FIX: Now returns UserDto list instead of AppUser list to prevent sensitive field exposure
    @GetMapping
    public List<UserDto> list() {
        List<AppUser> users = this.users.findAll();
        return dtoMapper.toUserDtoList(users);
    }

    // VULNERABILITY(API5: Broken Function Level Authorization) - allows regular users to delete anyone
    @DeleteMapping("/{id}")
    public ResponseEntity<?> delete(@PathVariable Long id) {
        users.deleteById(id);
        Map<String, String> response = new HashMap<>();
        response.put("status", "deleted");
        return ResponseEntity.ok(response);
    }
}
