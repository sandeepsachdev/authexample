package com.example.authexample.auth;

import jakarta.servlet.http.HttpServletRequest;

/**
 * Where the browser goes to log in with Auth0, which differs by protocol:
 * {@code /oauth2/authorization/auth0} (OpenID Connect) or {@code /saml2/authenticate/auth0} (SAML).
 *
 * Step-up MFA adds {@code ?mfa} to that URL, or {@code ?mfa=login} to also force a
 * completely new login (password and MFA code).
 */
public record LoginUrls(String protocolName, String login) {

    public static final String STEP_UP_PARAMETER = "mfa";
    public static final String FRESH_LOGIN = "login";

    public static LoginUrls oidc() {
        return new LoginUrls("OpenID Connect", "/oauth2/authorization/auth0");
    }

    public static LoginUrls saml() {
        return new LoginUrls("SAML", "/saml2/authenticate/auth0");
    }

    public String stepUp(boolean freshLogin) {
        return login + "?" + STEP_UP_PARAMETER + (freshLogin ? "=" + FRESH_LOGIN : "");
    }

    /** True if this login request is a step-up ({@code ?mfa} present). */
    public static boolean isStepUp(HttpServletRequest request) {
        return request.getParameterMap().containsKey(STEP_UP_PARAMETER);
    }

    /** True if this step-up should be a completely new login ({@code ?mfa=login}). */
    public static boolean isFreshLogin(HttpServletRequest request) {
        return FRESH_LOGIN.equals(request.getParameter(STEP_UP_PARAMETER));
    }
}
