package com.example.authexample.saml;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.view;

import java.io.ByteArrayOutputStream;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.Inflater;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.saml2.provider.service.authentication.DefaultSaml2AuthenticatedPrincipal;
import org.springframework.security.saml2.provider.service.authentication.Saml2Authentication;
import org.springframework.security.saml2.provider.service.registration.InMemoryRelyingPartyRegistrationRepository;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.web.util.UriComponentsBuilder;

import com.example.authexample.admin.Auth0ManagementClient;
import com.example.authexample.admin.Auth0Models;
import com.example.authexample.auth.AppUser;

/** The app with AUTH_PROTOCOL=saml: logging in with SAML instead of OpenID Connect. */
@SpringBootTest(properties = {
    "AUTH_PROTOCOL=saml",
    "AUTH0_DOMAIN=example.auth0.com",
    "AUTH0_CLIENT_ID=test-client"
    // No AUTH0_CLIENT_SECRET: SAML mode doesn't need one.
})
@AutoConfigureMockMvc
class SamlModeTests {

    private static final String ROLES = "https://authexample.demo/roles";
    private static final String STEP_UP = "https://authexample.demo/step_up_mfa";

    /** Uses the test IdP instead of downloading Auth0's SAML metadata. */
    @TestConfiguration
    static class TestRelyingParty {
        @Bean
        RelyingPartyRegistrationRepository relyingPartyRegistrationRepository() {
            return new InMemoryRelyingPartyRegistrationRepository(TestSamlIdp.registration());
        }
    }

    @Autowired
    MockMvc mvc;

    @MockitoBean
    Auth0ManagementClient auth0;

    // ---- Login ----

    @Test
    void homePageLinksToSamlLogin() throws Exception {
        mvc.perform(get("/"))
            .andExpect(status().isOk())
            .andExpect(content().string(containsString("href=\"/saml2/authenticate/auth0\"")))
            .andExpect(content().string(containsString(">SAML<")));
    }

    @Test
    void protectedPageSendsAnonymousUsersToSamlLogin() throws Exception {
        String location = mvc.perform(get("/profile"))
            .andExpect(status().is3xxRedirection())
            .andReturn().getResponse().getRedirectedUrl();
        assertThat(location).contains("/saml2/authenticate");
    }

    @Test
    void loginSendsAnAuthnRequestToAuth0() throws Exception {
        String location = redirectFrom("/saml2/authenticate/auth0");

        assertThat(location).startsWith(TestSamlIdp.SSO_URL + "?SAMLRequest=").doesNotContain("mfa=");
        String authnRequest = decodeAuthnRequest(location);
        assertThat(authnRequest)
            .contains("AssertionConsumerServiceURL=\"" + TestSamlIdp.ACS_URL + "\"")
            .contains(TestSamlIdp.SP_ENTITY_ID)
            .contains("ForceAuthn=\"false\"");
    }

    @Test
    void stepUpLoginAddsMfaParameterForTheAuth0Action() throws Exception {
        String location = redirectFrom("/saml2/authenticate/auth0?mfa");

        assertThat(location).startsWith(TestSamlIdp.SSO_URL + "?mfa=1&SAMLRequest=");
        assertThat(decodeAuthnRequest(location)).contains("ForceAuthn=\"false\"");
    }

    @Test
    void freshStepUpLoginAlsoForcesReauthentication() throws Exception {
        String location = redirectFrom("/saml2/authenticate/auth0?mfa=login");

        assertThat(location).contains("mfa=1");
        assertThat(decodeAuthnRequest(location)).contains("ForceAuthn=\"true\"");
    }

    @Test
    void publishesServiceProviderMetadataAtItsEntityId() throws Exception {
        mvc.perform(get("/saml2/service-provider-metadata/auth0"))
            .andExpect(status().isOk())
            .andExpect(content().string(containsString("entityID=\"" + TestSamlIdp.SP_ENTITY_ID + "\"")))
            .andExpect(content().string(containsString("Location=\"" + TestSamlIdp.ACS_URL + "\"")));
    }

    @Test
    void signedAssertionLogsUserInWithRolesFromAuth0() throws Exception {
        Map<String, List<String>> attributes = new LinkedHashMap<>();
        attributes.put("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name", List.of("Ada Lovelace"));
        attributes.put("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress", List.of("ada@example.com"));
        attributes.put(ROLES, List.of("admin", "authrole"));

        // Auth0 posts the response cross-site, without a CSRF token.
        MvcResult login = mvc.perform(post("/login/saml2/sso/auth0")
                .param("SAMLResponse", TestSamlIdp.signedResponse("auth0|ada", attributes)))
            .andExpect(status().is3xxRedirection())
            .andReturn();
        MockHttpSession session = (MockHttpSession) login.getRequest().getSession();

        Authentication auth = ((SecurityContext) session.getAttribute(
            HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY)).getAuthentication();
        assertThat(auth.getAuthorities()).extracting(Object::toString)
            .contains("ROLE_ADMIN", "ROLE_AUTHROLE").doesNotContain("ROLE_USER");
        AppUser user = AppUser.from(auth);
        assertThat(user.subject()).isEqualTo("auth0|ada");
        assertThat(user.displayName()).isEqualTo("Ada Lovelace");
        assertThat(user.issuedAt()).isBetween(Instant.now().minusSeconds(30), Instant.now());

        mvc.perform(get("/admin").session(session)).andExpect(status().isOk());
        mvc.perform(get("/profile").session(session))
            .andExpect(status().isOk())
            .andExpect(content().string(containsString("SAML assertion attributes")))
            .andExpect(content().string(containsString("ada@example.com")))
            .andExpect(content().string(containsString(">ADMIN<")));
    }

    @Test
    void assertionSignedWithAnUntrustedKeyIsRejected() throws Exception {
        MvcResult result = mvc.perform(post("/login/saml2/sso/auth0")
                .param("SAMLResponse", TestSamlIdp.responseSignedByAttacker("auth0|mallory", Map.of(ROLES, List.of("admin")))))
            .andReturn();

        assertThat(result.getRequest().getSession(false) == null ? null : result.getRequest().getSession(false)
            .getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY)).isNull();
        assertThat(result.getResponse().getStatus()).isNotEqualTo(200);
    }

    @Test
    void logoutAlsoEndsTheAuth0Session() throws Exception {
        mvc.perform(post("/logout").with(authentication(samlUser(Map.of(), "ROLE_MEMBER"))).with(csrf()))
            .andExpect(redirectedUrl("https://example.auth0.com/v2/logout?client_id=test-client&returnTo=http://localhost/"));
    }

    // ---- Step-up MFA with SAML ----

    private static final Auth0Models.Role ADMIN = new Auth0Models.Role("rol_admin", "admin", "Admins");

    private MockHttpSession pendingRoleChange() throws Exception {
        when(auth0.isConfigured()).thenReturn(true);
        when(auth0.listRoles()).thenReturn(List.of(ADMIN));
        when(auth0.getUserRoles("auth0|ada")).thenReturn(List.of());
        MockHttpSession session = new MockHttpSession();
        mvc.perform(post("/admin/users/{id}/roles", "auth0|ada").param("roleIds", "rol_admin")
                .session(session).with(authentication(samlUser(Map.of(), "ROLE_ADMIN"))).with(csrf()))
            .andExpect(redirectedUrl("/admin/users/auth0%7Cada/roles/verify"));
        return session;
    }

    @Test
    void addingRoleSendsAdminToSamlStepUp() throws Exception {
        MockHttpSession session = pendingRoleChange();

        mvc.perform(get("/admin/users/{id}/roles/verify", "auth0|ada").session(session)
                .with(authentication(samlUser(Map.of(), "ROLE_ADMIN"))))
            .andExpect(redirectedUrl("/saml2/authenticate/auth0?mfa"));
    }

    @Test
    void stepUpForcesNewLoginWhenSamlSessionAlreadyDidMfa() throws Exception {
        MockHttpSession session = pendingRoleChange();

        mvc.perform(get("/admin/users/{id}/roles/verify", "auth0|ada").session(session)
                .with(authentication(samlUser(Map.of(AppUser.SAML_AMR_ATTRIBUTE, List.of("pwd", "mfa")), "ROLE_ADMIN"))))
            .andExpect(redirectedUrl("/saml2/authenticate/auth0?mfa=login"));
    }

    @Test
    void recentStepUpAttributeInAssertionAllowsTheChange() throws Exception {
        MockHttpSession session = pendingRoleChange();
        when(auth0.getUser("auth0|ada")).thenReturn(
            new Auth0Models.User("auth0|ada", "ada@example.com", "Ada", null, null, 1, false));

        mvc.perform(get("/admin/users/{id}/roles/verify", "auth0|ada").session(session)
                .with(authentication(samlUser(Map.of(
                    STEP_UP, List.of("true"),
                    AppUser.SAML_ISSUED_AT_ATTRIBUTE, List.of(Instant.now().minusSeconds(10))), "ROLE_ADMIN"))))
            .andExpect(status().isOk())
            .andExpect(view().name("admin/roles-confirm"));
    }

    // ---- helpers ----

    private static Saml2Authentication samlUser(Map<String, List<Object>> extraAttributes, String... roles) {
        Map<String, List<Object>> attributes = new LinkedHashMap<>(extraAttributes);
        attributes.putIfAbsent("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name", List.of("Me"));
        DefaultSaml2AuthenticatedPrincipal principal = new DefaultSaml2AuthenticatedPrincipal("auth0|me", attributes);
        principal.setRelyingPartyRegistrationId("auth0");
        return new Saml2Authentication(principal, "<saml/>",
            java.util.Arrays.stream(roles).map(SimpleGrantedAuthority::new).toList());
    }

    private String redirectFrom(String url) throws Exception {
        return mvc.perform(get(url))
            .andExpect(status().is3xxRedirection())
            .andReturn().getResponse().getRedirectedUrl();
    }

    /** Redirect-binding AuthnRequests are deflated, then base64- and URL-encoded. */
    private static String decodeAuthnRequest(String location) throws Exception {
        String encoded = UriComponentsBuilder.fromUriString(location).build().getQueryParams().getFirst("SAMLRequest");
        byte[] deflated = Base64.getDecoder().decode(URLDecoder.decode(encoded, StandardCharsets.UTF_8));
        Inflater inflater = new Inflater(true);
        inflater.setInput(deflated);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[1024];
        while (!inflater.finished()) {
            out.write(buffer, 0, inflater.inflate(buffer));
        }
        return out.toString(StandardCharsets.UTF_8);
    }
}
