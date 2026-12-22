package com.example.authexample.admin;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

import org.springframework.security.oauth2.core.oidc.user.OidcUser;

/**
 * Checks that the user actually signed in to Auth0 recently (step-up re-authentication).
 *
 * Uses {@code auth_time}, when the user last entered their credentials, not {@code iat}:
 * a login that silently reuses the Auth0 session gets a brand-new token, but keeps the
 * {@code auth_time} of the original login. Only the forced re-login the step-up asks for
 * ({@code prompt=login}) moves {@code auth_time} forward.
 */
final class RecentLogin {

    private RecentLogin() {
    }

    static boolean verified(OidcUser user, Duration maxAge, Clock clock) {
        Instant authenticatedAt = user.getAuthenticatedAt();
        return authenticatedAt != null
            && !authenticatedAt.isBefore(clock.instant().minus(maxAge));
    }
}
