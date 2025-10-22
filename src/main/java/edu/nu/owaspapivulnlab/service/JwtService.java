package edu.nu.owaspapivulnlab.service;

import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.util.Date;
import java.util.Map;

/**
 * SECURITY FIX: JwtService with hardened JWT security
 * This service now includes issuer/audience validation and strict signature verification
 */
@Service
public class JwtService {

    @Value("${app.jwt.secret}")
    private String secret;

    @Value("${app.jwt.ttl-seconds}")
    private long ttlSeconds;
    
    @Value("${app.jwt.issuer}")
    private String issuer;
    
    @Value("${app.jwt.audience}")
    private String audience;

    /**
     * SECURITY FIX: Issue JWT with issuer and audience claims for enhanced security
     * @param subject the subject (username)
     * @param claims additional claims
     * @return the signed JWT token
     */
    public String issue(String subject, Map<String, Object> claims) {
        long now = System.currentTimeMillis();
        return Jwts.builder()
                .setSubject(subject)
                .addClaims(claims)
                .setIssuer(issuer) // SECURITY FIX: Include issuer claim
                .setAudience(audience) // SECURITY FIX: Include audience claim
                .setIssuedAt(new Date(now))
                .setExpiration(new Date(now + ttlSeconds * 1000))
                .signWith(getSigningKey(), SignatureAlgorithm.HS256) // SECURITY FIX: Use proper key handling
                .compact();
    }
    
    /**
     * SECURITY FIX: Parse and validate JWT with strict signature and claim validation
     * @param token the JWT token to parse
     * @return the claims if valid
     * @throws JwtException if the token is invalid
     */
    public Claims parseToken(String token) throws JwtException {
        return Jwts.parserBuilder()
                .setSigningKey(getSigningKey()) // SECURITY FIX: Use proper key handling
                .requireIssuer(issuer) // SECURITY FIX: Validate issuer
                .requireAudience(audience) // SECURITY FIX: Validate audience
                .build()
                .parseClaimsJws(token)
                .getBody();
    }
    
    /**
     * SECURITY FIX: Get signing key from secret with proper key handling
     * @return the signing key
     */
    private SecretKey getSigningKey() {
        return Keys.hmacShaKeyFor(secret.getBytes());
    }
    
    /**
     * SECURITY FIX: Check if token is expired
     * @param token the JWT token
     * @return true if expired, false otherwise
     */
    public boolean isTokenExpired(String token) {
        try {
            Claims claims = parseToken(token);
            return claims.getExpiration().before(new Date());
        } catch (JwtException e) {
            return true; // If we can't parse it, consider it expired
        }
    }
}
