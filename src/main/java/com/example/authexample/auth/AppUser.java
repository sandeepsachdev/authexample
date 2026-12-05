package com.example.authexample.auth;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.saml2.provider.service.authentication.Saml2AuthenticatedPrincipal;

/**
 * The signed-in user, whichever protocol they logged in with: OpenID Connect (an
 * {@link OidcUser} built from the ID token) or SAML (a {@link Saml2AuthenticatedPrincipal}
 * built from the assertion). Controllers take this as a parameter instead of either type.
 *
 * @param subject              Auth0 user ID, e.g. "auth0|123"
 * @param attributes           ID token claims (OIDC) or assertion attributes (SAML)
 * @param authenticationMethods how the Auth0 session logged in, e.g. ["pwd", "mfa"]
 * @param issuedAt             when the ID token or SAML assertion was issued
 */
public record AppUser(String subject, String displayName, String email, String picture,
        Map<String, Object> attributes, List<String> authenticationMethods, Instant issuedAt) {

    /**
     * SAML has no standard "amr", so the Auth0 Action (auth0/add-roles-to-tokens.js) sends
     * the session's authentication methods in this attribute.
     */
    public static final String SAML_AMR_ATTRIBUTE = "https://authexample.demo/amr";

    /** Added by Auth0SamlResponseConverter: the assertion's IssueInstant (SAML's "iat"). */
    public static final String SAML_ISSUED_AT_ATTRIBUTE = "urn:authexample:saml:issue-instant";

    // Attribute names Auth0's SAML2 Web App add-on uses by default.
    static final String SAML_NAME_ID = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier";
    static final String SAML_NAME = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name";
    static final String SAML_EMAIL = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress";
    static final String SAML_NICKNAME = "http://schemas.auth0.com/nickname";
    static final String SAML_PICTURE = "http://schemas.auth0.com/picture";

    /** The current user, or null when nobody is signed in. */
    public static AppUser from(Authentication authentication) {
        if (authentication == null) {
            return null;
        }
        if (authentication.getPrincipal() instanceof OidcUser oidc) {
            return fromOidc(oidc);
        }
        if (authentication.getPrincipal() instanceof Saml2AuthenticatedPrincipal saml) {
            return fromSaml(saml);
        }
        return null;
    }

    /** True if the attribute is boolean true, or the text "true" (SAML attribute values are text). */
    public boolean isTrue(String attribute) {
        Object value = attributes.get(attribute);
        return value instanceof Boolean b ? b : value != null && "true".equalsIgnoreCase(value.toString());
    }

    private static AppUser fromOidc(OidcUser user) {
        return new AppUser(
            user.getSubject(),
            firstNonNull(user.getFullName(), user.getNickName(), user.getSubject()),
            user.getEmail(),
            user.getPicture(),
            Collections.unmodifiableMap(new TreeMap<>(user.getClaims())),
            user.getAuthenticationMethods() == null ? List.of() : List.copyOf(user.getAuthenticationMethods()),
            user.getIssuedAt());
    }

    private static AppUser fromSaml(Saml2AuthenticatedPrincipal principal) {
        // Single-valued attributes become plain values; multi-valued ones stay lists.
        Map<String, Object> attributes = new TreeMap<>();
        principal.getAttributes().forEach((name, values) ->
            attributes.put(name, values.size() == 1 ? values.get(0) : List.copyOf(values)));

        List<String> methods = new ArrayList<>();
        principal.getAttributes().getOrDefault(SAML_AMR_ATTRIBUTE, List.of()).forEach(m -> methods.add(m.toString()));
        String subject = firstNonNull(text(attributes.get(SAML_NAME_ID)), principal.getName());

        return new AppUser(
            subject,
            firstNonNull(text(attributes.get(SAML_NAME)), text(attributes.get(SAML_NICKNAME)),
                text(attributes.get(SAML_EMAIL)), subject),
            text(attributes.get(SAML_EMAIL)),
            text(attributes.get(SAML_PICTURE)),
            Collections.unmodifiableMap(attributes),
            List.copyOf(methods),
            attributes.get(SAML_ISSUED_AT_ATTRIBUTE) instanceof Instant issued ? issued : null);
    }

    private static String text(Object value) {
        return value == null ? null : value.toString();
    }

    @SafeVarargs
    private static <T> T firstNonNull(T... values) {
        for (T value : values) {
            if (value != null) {
                return value;
            }
        }
        return null;
    }
}
