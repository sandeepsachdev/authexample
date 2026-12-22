package com.example.authexample.admin;

import java.io.Serializable;
import java.time.Instant;

import org.springframework.security.oauth2.core.oidc.user.OidcUser;

/**
 * Kept in the session while an admin is away at Auth0 signing in again (step-up).
 *
 * Records the {@code auth_time} of the login they had before leaving. They count as having
 * signed in again only if they come back with a later {@code auth_time}: a login that reuses
 * the Auth0 session gets a new token but keeps the old {@code auth_time}. Comparing two
 * Auth0 timestamps also means the server's clock doesn't matter.
 */
record StepUpAttempt(String userId, Instant authTimeBefore) implements Serializable {

    static final String SESSION_KEY = StepUpAttempt.class.getName();

    boolean signedInAgain(OidcUser user) {
        Instant authTimeNow = user.getAuthenticatedAt();
        return authTimeNow != null && (authTimeBefore == null || authTimeNow.isAfter(authTimeBefore));
    }
}
