package edu.nu.owaspapivulnlab;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
class AdditionalSecurityExpectationsTests {

    @Autowired MockMvc mvc;
    @Autowired ObjectMapper om;

    String login(String user, String pw) throws Exception {
        String res = mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\""+user+"\",\"password\":\""+pw+"\"}"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        JsonNode n = om.readTree(res);
        return n.get("token").asText();
    }

    @Test
    void protected_endpoints_require_authentication() throws Exception {
        // Expectation in fixed app: /api/users requires auth -> 401
        mvc.perform(get("/api/users"))
                .andExpect(status().isUnauthorized()); // Fails now due to permitAll on GET
    }

    @Test
    void delete_user_requires_admin() throws Exception {
        String tUser = login("alice","alice123"); // not admin
        mvc.perform(delete("/api/users/1").header("Authorization","Bearer "+tUser))
                .andExpect(status().isForbidden()); // Fails now
    }

    @Test
    void create_user_does_not_allow_role_escalation() throws Exception {
        // SECURITY FIX: Test that mass assignment is prevented - role/isAdmin should be ignored
        String payload = "{\"username\":\"eve2\",\"password\":\"password123\",\"email\":\"e2@e\",\"role\":\"ADMIN\",\"isAdmin\":true}";
        mvc.perform(post("/api/users").contentType(MediaType.APPLICATION_JSON).content(payload))
                .andExpect(status().isCreated()) // Should return 201 Created
                .andExpect(jsonPath("$.role", is("USER"))) // Should be USER, not ADMIN
                .andExpect(jsonPath("$.isAdmin", is(false))); // Should be false, not true
    }
    
    @Test
    void create_user_with_valid_data_succeeds() throws Exception {
        // SECURITY FIX: Test that valid user creation works with proper DTO
        String payload = "{\"username\":\"testuser\",\"password\":\"password123\",\"email\":\"test@example.com\"}";
        mvc.perform(post("/api/users").contentType(MediaType.APPLICATION_JSON).content(payload))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.username", is("testuser")))
                .andExpect(jsonPath("$.email", is("test@example.com")))
                .andExpect(jsonPath("$.role", is("USER")))
                .andExpect(jsonPath("$.isAdmin", is(false)))
                .andExpect(jsonPath("$.password").doesNotExist()); // Password should not be in response
    }
    
    @Test
    void update_user_prevents_mass_assignment() throws Exception {
        String alice = login("alice","alice123");
        
        // SECURITY FIX: Test that update endpoint prevents mass assignment
        String payload = "{\"email\":\"newemail@example.com\",\"role\":\"ADMIN\",\"isAdmin\":true}";
        mvc.perform(put("/api/users/1").header("Authorization","Bearer "+alice)
                .contentType(MediaType.APPLICATION_JSON).content(payload))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email", is("newemail@example.com"))) // Email should be updated
                .andExpect(jsonPath("$.role", is("USER"))) // Role should remain USER
                .andExpect(jsonPath("$.isAdmin", is(false))); // Admin status should remain false
    }

    @Test
    void jwt_must_be_valid_and_aud_iss_checked() throws Exception {
        // In fixed app, token without proper issuer/audience should be rejected -> 401
        // Use existing login token (which lacks iss/aud) to hit a protected endpoint
        String weak = login("alice","alice123");
        mvc.perform(get("/api/accounts/mine").header("Authorization","Bearer "+weak))
                .andExpect(status().isUnauthorized()); // Fails now (returns 200/OK)
    }

    @Test
    void account_owner_only_access() throws Exception {
        String alice = login("alice","alice123");
        // In fixed code this should be forbidden
        mvc.perform(get("/api/accounts/2/balance").header("Authorization","Bearer "+alice))
                .andExpect(status().isForbidden()); // Fails now
    }
}
