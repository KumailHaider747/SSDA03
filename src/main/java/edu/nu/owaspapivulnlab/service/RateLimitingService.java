package edu.nu.owaspapivulnlab.service;

import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.Refill;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * SECURITY FIX: RateLimitingService provides rate limiting functionality using Bucket4j
 * This prevents abuse and brute-force attacks on critical endpoints
 */
@Service
public class RateLimitingService {
    
    private final Map<String, Bucket> buckets = new ConcurrentHashMap<>();
    
    // SECURITY FIX: Define different rate limits for different endpoint types
    private static final int LOGIN_ATTEMPTS_PER_MINUTE = 5; // Prevent brute-force attacks
    private static final int TRANSFER_ATTEMPTS_PER_MINUTE = 10; // Prevent rapid transfers
    private static final int DELETE_ATTEMPTS_PER_MINUTE = 3; // Prevent rapid deletions
    private static final int GENERAL_REQUESTS_PER_MINUTE = 60; // General API usage
    
    /**
     * SECURITY FIX: Get or create a bucket for rate limiting based on client IP and endpoint type
     * @param clientIp the client's IP address
     * @param endpointType the type of endpoint being accessed
     * @return the rate limiting bucket
     */
    public Bucket getBucket(String clientIp, EndpointType endpointType) {
        String key = clientIp + ":" + endpointType.name();
        
        return buckets.computeIfAbsent(key, k -> {
            Bandwidth limit = getBandwidthForEndpointType(endpointType);
            return Bucket.builder()
                    .addLimit(limit)
                    .build();
        });
    }
    
    /**
     * SECURITY FIX: Define bandwidth limits for different endpoint types
     * @param endpointType the type of endpoint
     * @return the bandwidth limit configuration
     */
    private Bandwidth getBandwidthForEndpointType(EndpointType endpointType) {
        switch (endpointType) {
            case LOGIN:
                // SECURITY FIX: Strict rate limiting for login attempts to prevent brute-force attacks
                return Bandwidth.classic(LOGIN_ATTEMPTS_PER_MINUTE, Refill.intervally(LOGIN_ATTEMPTS_PER_MINUTE, Duration.ofMinutes(1)));
            case TRANSFER:
                // SECURITY FIX: Moderate rate limiting for transfer operations
                return Bandwidth.classic(TRANSFER_ATTEMPTS_PER_MINUTE, Refill.intervally(TRANSFER_ATTEMPTS_PER_MINUTE, Duration.ofMinutes(1)));
            case DELETE:
                // SECURITY FIX: Strict rate limiting for delete operations
                return Bandwidth.classic(DELETE_ATTEMPTS_PER_MINUTE, Refill.intervally(DELETE_ATTEMPTS_PER_MINUTE, Duration.ofMinutes(1)));
            case GENERAL:
            default:
                // SECURITY FIX: General rate limiting for API usage
                return Bandwidth.classic(GENERAL_REQUESTS_PER_MINUTE, Refill.intervally(GENERAL_REQUESTS_PER_MINUTE, Duration.ofMinutes(1)));
        }
    }
    
    /**
     * SECURITY FIX: Check if a request is allowed based on rate limiting
     * @param clientIp the client's IP address
     * @param endpointType the type of endpoint being accessed
     * @return true if the request is allowed, false if rate limited
     */
    public boolean isAllowed(String clientIp, EndpointType endpointType) {
        Bucket bucket = getBucket(clientIp, endpointType);
        return bucket.tryConsume(1);
    }
    
    /**
     * SECURITY FIX: Get the remaining tokens for a client and endpoint type
     * @param clientIp the client's IP address
     * @param endpointType the type of endpoint being accessed
     * @return the number of remaining tokens
     */
    public long getRemainingTokens(String clientIp, EndpointType endpointType) {
        Bucket bucket = getBucket(clientIp, endpointType);
        return bucket.getAvailableTokens();
    }
    
    /**
     * SECURITY FIX: Enum to define different types of endpoints for rate limiting
     */
    public enum EndpointType {
        LOGIN,      // Authentication endpoints
        TRANSFER,   // Money transfer endpoints
        DELETE,     // Delete operations
        GENERAL     // General API endpoints
    }
}
