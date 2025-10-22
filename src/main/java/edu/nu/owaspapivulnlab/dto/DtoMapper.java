package edu.nu.owaspapivulnlab.dto;

import edu.nu.owaspapivulnlab.model.Account;
import edu.nu.owaspapivulnlab.model.AppUser;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.stream.Collectors;

/**
 * Mapper utility to convert between entities and DTOs.
 * This ensures sensitive fields are properly excluded from API responses.
 */
@Component
public class DtoMapper {

    /**
     * Converts AppUser entity to UserDto, excluding sensitive fields.
     */
    public UserDto toUserDto(AppUser user) {
        if (user == null) {
            return null;
        }
        return UserDto.builder()
                .id(user.getId())
                .username(user.getUsername())
                .email(user.getEmail())
                .build();
    }

    /**
     * Converts Account entity to AccountDto.
     */
    public AccountDto toAccountDto(Account account) {
        if (account == null) {
            return null;
        }
        return AccountDto.builder()
                .id(account.getId())
                .ownerUserId(account.getOwnerUserId())
                .iban(account.getIban())
                .balance(account.getBalance())
                .build();
    }

    /**
     * Converts UserCreateDto to AppUser entity for creation.
     * Sets default values for sensitive fields.
     */
    public AppUser toAppUser(UserCreateDto userCreateDto) {
        if (userCreateDto == null) {
            return null;
        }
        return AppUser.builder()
                .username(userCreateDto.getUsername())
                .password(userCreateDto.getPassword())
                .email(userCreateDto.getEmail())
                .role("USER") // Default role, not from client input
                .isAdmin(false) // Default admin status, not from client input
                .build();
    }

    /**
     * Converts a list of AppUser entities to UserDto list.
     */
    public List<UserDto> toUserDtoList(List<AppUser> users) {
        if (users == null) {
            return null;
        }
        return users.stream()
                .map(this::toUserDto)
                .collect(Collectors.toList());
    }

    /**
     * Converts a list of Account entities to AccountDto list.
     */
    public List<AccountDto> toAccountDtoList(List<Account> accounts) {
        if (accounts == null) {
            return null;
        }
        return accounts.stream()
                .map(this::toAccountDto)
                .collect(Collectors.toList());
    }
}
