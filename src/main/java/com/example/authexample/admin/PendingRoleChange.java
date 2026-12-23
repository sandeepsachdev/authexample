package com.example.authexample.admin;

import java.io.Serializable;
import java.util.Set;

/**
 * Role selection an admin submitted, kept in the session while they sign in again (step-up).
 * {@code reauthenticated} becomes true once they have, and only for this one change.
 */
record PendingRoleChange(String userId, Set<String> wantedRoleIds, boolean reauthenticated) implements Serializable {

    static final String SESSION_KEY = PendingRoleChange.class.getName();

    PendingRoleChange(String userId, Set<String> wantedRoleIds) {
        this(userId, wantedRoleIds, false);
    }

    PendingRoleChange markReauthenticated() {
        return new PendingRoleChange(userId, wantedRoleIds, true);
    }
}
