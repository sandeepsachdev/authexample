/**
 * Auth0 Post-Login Action: adds the user's RBAC roles to what Auth0 sends the app.
 *
 * - OpenID Connect logins (AUTH_PROTOCOL=oidc): a custom claim in the ID and access tokens.
 * - SAML logins (AUTH_PROTOCOL=saml): an attribute in the SAML assertion, plus the session's
 *   authentication methods (SAML has no standard "amr"; step-up MFA uses it).
 *
 * Paste this into Auth0 Dashboard → Actions → Library → Create Action
 * (trigger: "Login / Post Login"), Deploy it, then add it to the Login flow
 * (Actions → Triggers → post-login).
 *
 * The namespace must match app.auth0.roles-claim / AUTH0_ROLES_CLAIM in the app.
 */
exports.onExecutePostLogin = async (event, api) => {
  const namespace = 'https://authexample.demo';
  const roles = (event.authorization && event.authorization.roles) || [];

  if (event.transaction && event.transaction.protocol === 'samlp') {
    const methods = ((event.authentication && event.authentication.methods) || []).map((m) => m.name);
    api.samlResponse.setAttribute(`${namespace}/roles`, roles);
    api.samlResponse.setAttribute(`${namespace}/amr`, methods);
    return;
  }

  api.idToken.setCustomClaim(`${namespace}/roles`, roles);
  api.accessToken.setCustomClaim(`${namespace}/roles`, roles);
};
