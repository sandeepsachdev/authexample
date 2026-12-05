package com.example.authexample.config;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import org.opensaml.saml.saml2.core.Assertion;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.saml2.provider.service.authentication.DefaultSaml2AuthenticatedPrincipal;
import org.springframework.security.saml2.provider.service.authentication.OpenSaml4AuthenticationProvider;
import org.springframework.security.saml2.provider.service.authentication.OpenSaml4AuthenticationProvider.ResponseToken;
import org.springframework.security.saml2.provider.service.authentication.Saml2AuthenticatedPrincipal;
import org.springframework.security.saml2.provider.service.authentication.Saml2Authentication;

import com.example.authexample.auth.AppUser;

/**
 * Turns Auth0's SAML response into a Spring Security login, like {@link Auth0RolesMapper}
 * does for OIDC: each value of the roles attribute (added by the Auth0 Action in
 * auth0/add-roles-to-tokens.js) becomes ROLE_ADMIN etc. It also records when the assertion
 * was issued, which step-up MFA uses to check the login is recent.
 */
public class Auth0SamlResponseConverter implements Converter<ResponseToken, Saml2Authentication> {

    private final Converter<ResponseToken, Saml2Authentication> defaults =
        OpenSaml4AuthenticationProvider.createDefaultResponseAuthenticationConverter();
    private final String rolesAttribute;

    public Auth0SamlResponseConverter(String rolesAttribute) {
        this.rolesAttribute = rolesAttribute;
    }

    @Override
    public Saml2Authentication convert(ResponseToken token) {
        Instant issuedAt = token.getResponse().getAssertions().stream()
            .findFirst().map(Assertion::getIssueInstant).orElse(null);
        return withRolesAndIssueTime(defaults.convert(token), issuedAt, rolesAttribute);
    }

    static Saml2Authentication withRolesAndIssueTime(Saml2Authentication authentication, Instant issuedAt,
            String rolesAttribute) {
        Saml2AuthenticatedPrincipal principal = (Saml2AuthenticatedPrincipal) authentication.getPrincipal();

        Map<String, List<Object>> attributes = new LinkedHashMap<>(principal.getAttributes());
        if (issuedAt != null) {
            attributes.put(AppUser.SAML_ISSUED_AT_ATTRIBUTE, List.of(issuedAt));
        }
        DefaultSaml2AuthenticatedPrincipal enriched =
            new DefaultSaml2AuthenticatedPrincipal(principal.getName(), attributes, principal.getSessionIndexes());
        enriched.setRelyingPartyRegistrationId(principal.getRelyingPartyRegistrationId());

        // Roles come only from Auth0: drop Spring's generic ROLE_USER, keep other authorities.
        Set<GrantedAuthority> authorities = new LinkedHashSet<>();
        authentication.getAuthorities().stream()
            .filter(a -> !a.getAuthority().startsWith("ROLE_"))
            .forEach(authorities::add);
        for (Object role : principal.getAttributes().getOrDefault(rolesAttribute, new ArrayList<>())) {
            authorities.add(new SimpleGrantedAuthority("ROLE_" + role.toString().trim().toUpperCase(Locale.ROOT)));
        }
        return new Saml2Authentication(enriched, authentication.getSaml2Response(), authorities);
    }
}
