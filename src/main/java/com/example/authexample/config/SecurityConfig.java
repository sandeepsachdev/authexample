package com.example.authexample.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.access.hierarchicalroles.RoleHierarchyImpl;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.saml2.provider.service.authentication.OpenSaml4AuthenticationProvider;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.logout.LogoutSuccessHandler;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;
import org.springframework.web.util.UriComponentsBuilder;

import com.example.authexample.auth.LoginUrls;

/**
 * Security setup. The login protocol is chosen with AUTH_PROTOCOL, which activates the
 * "oidc" (default) or "saml" Spring profile; everything except the login itself is shared.
 */
@Configuration
public class SecurityConfig {

    static final String SAML_METADATA_URL = "/saml2/service-provider-metadata/{registrationId}";

    private final String domain;
    private final String clientId;
    private final String rolesClaim;

    public SecurityConfig(
            @Value("${app.auth0.domain}") String domain,
            @Value("${app.auth0.client-id}") String clientId,
            @Value("${app.auth0.roles-claim}") String rolesClaim) {
        this.domain = domain;
        this.clientId = clientId;
        this.rolesClaim = rolesClaim;
    }

    /** Log in with OpenID Connect (OAuth 2.0): the default. */
    @Bean
    @Profile("oidc")
    SecurityFilterChain oidcFilterChain(HttpSecurity http, ClientRegistrationRepository clientRegistrations)
            throws Exception {
        applyCommonRules(http);
        http
            // Redirects unauthenticated users to Auth0's Universal Login page, and maps the
            // Auth0 roles claim to Spring Security roles on the way back.
            // "?mfa" on the login URL requests MFA (step-up authentication).
            .oauth2Login(oauth2 -> oauth2
                .authorizationEndpoint(authz -> authz
                    .authorizationRequestResolver(new StepUpAuthorizationRequestResolver(clientRegistrations)))
                .userInfoEndpoint(userInfo -> userInfo.userAuthoritiesMapper(new Auth0RolesMapper(rolesClaim))));
        return http.build();
    }

    /** Log in with SAML 2.0, using Auth0's "SAML2 Web App" add-on as the identity provider. */
    @Bean
    @Profile("saml")
    SecurityFilterChain samlFilterChain(HttpSecurity http, RelyingPartyRegistrationRepository relyingParties)
            throws Exception {
        applyCommonRules(http);
        OpenSaml4AuthenticationProvider samlProvider = new OpenSaml4AuthenticationProvider();
        samlProvider.setResponseAuthenticationConverter(new Auth0SamlResponseConverter(rolesClaim));
        http
            // Redirects unauthenticated users to Auth0 with a SAML AuthnRequest, and reads the
            // signed assertion Auth0 posts back, mapping its roles attribute to Spring roles.
            .saml2Login(saml -> saml
                .authenticationManager(new ProviderManager(samlProvider))
                .authenticationRequestResolver(new SamlStepUpAuthenticationRequestResolver(relyingParties)))
            // Publishes this app's SAML metadata at its entity ID URL.
            .saml2Metadata(metadata -> metadata.metadataUrl(SAML_METADATA_URL));
        return http.build();
    }

    @Bean
    @Profile("oidc")
    LoginUrls oidcLoginUrls() {
        return LoginUrls.oidc();
    }

    @Bean
    @Profile("saml")
    LoginUrls samlLoginUrls() {
        return LoginUrls.saml();
    }

    /** Fails fast on a typo such as AUTH_PROTOCOL=sam1, instead of starting with no login configured. */
    @Bean
    @Profile("!oidc & !saml")
    LoginUrls unknownAuthProtocol(@Value("${AUTH_PROTOCOL:}") String protocol) {
        throw new IllegalStateException("AUTH_PROTOCOL must be 'oidc' or 'saml', not '" + protocol + "'");
    }

    private void applyCommonRules(HttpSecurity http) throws Exception {
        http
            // Access levels: public -> any signed-in user -> MEMBER -> ADMIN.
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/", "/css/**", "/error", "/actuator/health/**",
                    "/saml2/service-provider-metadata/**").permitAll()
                .requestMatchers("/admin/**").hasRole("ADMIN")
                .requestMatchers("/members/**").hasRole("MEMBER")
                .anyRequest().authenticated())
            // Signed-in users without the required role see a friendly 403 page.
            .exceptionHandling(ex -> ex.accessDeniedPage("/access-denied"))
            // Clears the local session, then signs the user out of Auth0 too.
            .logout(logout -> logout.logoutSuccessHandler(auth0LogoutHandler()));
    }

    /** An admin can do everything a member can, without needing both roles in Auth0. */
    @Bean
    static RoleHierarchy roleHierarchy() {
        return RoleHierarchyImpl.withDefaultRolePrefix()
            .role("ADMIN").implies("MEMBER")
            .build();
    }

    /**
     * Auth0 keeps its own session, so after logging out locally we send the browser to
     * Auth0's /v2/logout endpoint, which then returns the user to our home page. This works
     * for both OIDC and SAML logins.
     * The "returnTo" URL must be listed under "Allowed Logout URLs" in the Auth0 dashboard.
     */
    private LogoutSuccessHandler auth0LogoutHandler() {
        return (request, response, authentication) -> {
            String returnTo = ServletUriComponentsBuilder.fromCurrentContextPath().path("/").toUriString();
            String logoutUrl = UriComponentsBuilder.fromUriString("https://" + domain + "/v2/logout")
                .queryParam("client_id", clientId)
                .queryParam("returnTo", returnTo)
                .encode()
                .toUriString();
            response.sendRedirect(logoutUrl);
        };
    }
}
