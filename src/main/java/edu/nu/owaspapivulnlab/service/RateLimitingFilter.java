package edu.nu.owaspapivulnlab.service;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;

/**
 * SECURITY FIX: RateLimitingFilter intercepts requests and applies rate limiting
 * This prevents abuse and brute-force attacks on critical endpoints
 */
@Component
public class RateLimitingFilter extends OncePerRequestFilter {
    
    @Autowired
    private RateLimitingService rateLimitingService;
    
    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        
        String clientIp = getClientIpAddress(request);
        String requestPath = request.getRequestURI();
        String method = request.getMethod();
        
        // SECURITY FIX: Determine endpoint type based on request path and method
        RateLimitingService.EndpointType endpointType = determineEndpointType(requestPath, method);
        
        // SECURITY FIX: Check if request is allowed based on rate limiting
        if (!rateLimitingService.isAllowed(clientIp, endpointType)) {
            // SECURITY FIX: Return 429 Too Many Requests when rate limit is exceeded
            response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
            response.setContentType("application/json");
            
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("error", "Rate limit exceeded");
            errorResponse.put("message", "Too many requests. Please try again later.");
            errorResponse.put("endpoint", requestPath);
            errorResponse.put("remainingTokens", rateLimitingService.getRemainingTokens(clientIp, endpointType));
            
            response.getWriter().write(convertToJson(errorResponse));
            return;
        }
        
        // SECURITY FIX: Add rate limiting headers to response
        long remainingTokens = rateLimitingService.getRemainingTokens(clientIp, endpointType);
        response.setHeader("X-RateLimit-Remaining", String.valueOf(remainingTokens));
        response.setHeader("X-RateLimit-Endpoint", endpointType.name());
        
        filterChain.doFilter(request, response);
    }
    
    /**
     * SECURITY FIX: Determine the endpoint type for rate limiting based on request path and method
     * @param requestPath the request path
     * @param method the HTTP method
     * @return the endpoint type for rate limiting
     */
    private RateLimitingService.EndpointType determineEndpointType(String requestPath, String method) {
        // SECURITY FIX: Login endpoints - prevent brute-force attacks
        if (requestPath.contains("/api/auth/login")) {
            return RateLimitingService.EndpointType.LOGIN;
        }
        
        // SECURITY FIX: Transfer endpoints - prevent rapid money transfers
        if (requestPath.contains("/api/accounts/") && requestPath.contains("/transfer")) {
            return RateLimitingService.EndpointType.TRANSFER;
        }
        
        // SECURITY FIX: Delete endpoints - prevent rapid deletions
        if ("DELETE".equals(method) && requestPath.contains("/api/users/")) {
            return RateLimitingService.EndpointType.DELETE;
        }
        
        // SECURITY FIX: General API endpoints
        return RateLimitingService.EndpointType.GENERAL;
    }
    
    /**
     * SECURITY FIX: Get the client's IP address, considering proxy headers
     * @param request the HTTP request
     * @return the client's IP address
     */
    private String getClientIpAddress(HttpServletRequest request) {
        String xForwardedFor = request.getHeader("X-Forwarded-For");
        if (xForwardedFor != null && !xForwardedFor.isEmpty()) {
            return xForwardedFor.split(",")[0].trim();
        }
        
        String xRealIp = request.getHeader("X-Real-IP");
        if (xRealIp != null && !xRealIp.isEmpty()) {
            return xRealIp;
        }
        
        return request.getRemoteAddr();
    }
    
    /**
     * SECURITY FIX: Simple JSON conversion for error responses
     * @param map the map to convert to JSON
     * @return JSON string representation
     */
    private String convertToJson(Map<String, Object> map) {
        StringBuilder json = new StringBuilder("{");
        boolean first = true;
        for (Map.Entry<String, Object> entry : map.entrySet()) {
            if (!first) {
                json.append(",");
            }
            json.append("\"").append(entry.getKey()).append("\":");
            if (entry.getValue() instanceof String) {
                json.append("\"").append(entry.getValue()).append("\"");
            } else {
                json.append(entry.getValue());
            }
            first = false;
        }
        json.append("}");
        return json.toString();
    }
}
