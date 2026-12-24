package com.example.authexample.config;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;

/**
 * Builds the redirect to Auth0's login page. For a "step-up" login
 * ({@code /oauth2/authorization/auth0?reauth}) it forces the user to sign in again, even
 * though they still have an Auth0 session:
 * <ul>
 *   <li>{@code prompt=login}: Auth0 shows the login page instead of reusing the session.</li>
 *   <li>{@code max_age=0}: the session can't count as recent enough, and Auth0 must put
 *       {@code auth_time} (when the user actually signed in) in the ID token.</li>
 *   <li>{@code login_hint}: the signed-in user's email, so Auth0 fills it in on the login page.</li>
 * </ul>
 * If the tenant requires MFA on every login, Auth0 asks for it here too, as for any login.
 */
public class StepUpAuthorizationRequestResolver implements OAuth2AuthorizationRequestResolver {

    public static final String STEP_UP_PARAMETER = "reauth";

    private final DefaultOAuth2AuthorizationRequestResolver defaults;

    public StepUpAuthorizationRequestResolver(ClientRegistrationRepository clientRegistrations) {
        this.defaults = new DefaultOAuth2AuthorizationRequestResolver(clientRegistrations,
            OAuth2AuthorizationRequestRedirectFilter.DEFAULT_AUTHORIZATION_REQUEST_BASE_URI);
    }

    @Override
    public OAuth2AuthorizationRequest resolve(HttpServletRequest request) {
        return stepUpIfRequested(request, defaults.resolve(request));
    }

    @Override
    public OAuth2AuthorizationRequest resolve(HttpServletRequest request, String clientRegistrationId) {
        return stepUpIfRequested(request, defaults.resolve(request, clientRegistrationId));
    }

    private static OAuth2AuthorizationRequest stepUpIfRequested(HttpServletRequest request,
            OAuth2AuthorizationRequest authorizationRequest) {
        if (authorizationRequest == null || request.getParameter(STEP_UP_PARAMETER) == null) {
            return authorizationRequest;
        }
        String email = currentUserEmail();
        return OAuth2AuthorizationRequest.from(authorizationRequest)
            .additionalParameters(params -> {
                params.put("prompt", "login");
                params.put("max_age", "0");
                if (email != null) {
                    params.put("login_hint", email);
                }
            })
            .build();
    }

    private static String currentUserEmail() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        return authentication != null && authentication.getPrincipal() instanceof OidcUser user
            && user.getEmail() != null && !user.getEmail().isBlank() ? user.getEmail() : null;
    }
}
