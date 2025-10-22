package edu.nu.owaspapivulnlab.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.filter.OncePerRequestFilter;
import io.jsonwebtoken.*;
import edu.nu.owaspapivulnlab.service.RateLimitingFilter;
import edu.nu.owaspapivulnlab.service.JwtService;

import java.io.IOException;
import java.util.Collections;

@Configuration
public class SecurityConfig {

    @Autowired
    private RateLimitingFilter rateLimitingFilter;
    
    @Autowired
    private JwtService jwtService;

    // SECURITY FIX: Strengthened SecurityFilterChain with proper access control and rate limiting
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http.csrf(csrf -> csrf.disable()); // APIs typically stateless; but add CSRF for state-changing in real apps
        http.sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS));

        http.authorizeHttpRequests(reg -> reg
                // SECURITY FIX: Only allow authentication endpoints and H2 console without authentication
                .requestMatchers("/api/auth/**", "/h2-console/**").permitAll()
                // SECURITY FIX: Require authentication for all user management endpoints
                .requestMatchers("/api/users/**").authenticated()
                // SECURITY FIX: Require authentication for all account endpoints
                .requestMatchers("/api/accounts/**").authenticated()
                // SECURITY FIX: Require ADMIN role for admin endpoints
                .requestMatchers("/api/admin/**").hasRole("ADMIN")
                // SECURITY FIX: Require authentication for all other API endpoints
                .requestMatchers("/api/**").authenticated()
                .anyRequest().authenticated()
        );

        http.headers(h -> h.frameOptions(f -> f.disable())); // allow H2 console

        // SECURITY FIX: Add rate limiting filter before JWT filter to prevent abuse
        http.addFilterBefore(rateLimitingFilter, org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter.class);
        http.addFilterBefore(new JwtFilter(jwtService), org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }

    // SECURITY FIX: Hardened JWT filter with strict signature and claim validation
    static class JwtFilter extends OncePerRequestFilter {
        private final JwtService jwtService;
        
        JwtFilter(JwtService jwtService) { 
            this.jwtService = jwtService; 
        }

        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws ServletException, IOException {
            String auth = request.getHeader("Authorization");
            if (auth != null && auth.startsWith("Bearer ")) {
                String token = auth.substring(7);
                try {
                    // SECURITY FIX: Use hardened JWT service with strict validation
                    Claims claims = jwtService.parseToken(token);
                    
                    // SECURITY FIX: Additional validation for token expiry
                    if (jwtService.isTokenExpired(token)) {
                        SecurityContextHolder.clearContext();
                        chain.doFilter(request, response);
                        return;
                    }
                    
                    String user = claims.getSubject();
                    String role = (String) claims.get("role");
                    UsernamePasswordAuthenticationToken authn = new UsernamePasswordAuthenticationToken(user, null,
                            role != null ? Collections.singletonList(new SimpleGrantedAuthority("ROLE_" + role)) : Collections.emptyList());
                    SecurityContextHolder.getContext().setAuthentication(authn);
                } catch (JwtException e) {
                    // SECURITY FIX: Strict JWT validation - clear authentication context on any JWT error
                    SecurityContextHolder.clearContext();
                    // Note: Let Spring Security handle the 401 response for protected endpoints
                }
            }
            chain.doFilter(request, response);
        }
    }
}
