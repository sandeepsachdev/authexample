# authexample — Spring Boot + Auth0 on Railway

A minimal Spring Boot 3 web app that shows how to add **Auth0** login to a Java web app
with Spring Security, packaged to deploy on **[Railway](https://railway.com)** with one click.

Users can log in with either protocol, chosen with one setting:

| `AUTH_PROTOCOL` | Login protocol | Setup |
|-----------------|----------------|-------|
| `oidc` (default) | OpenID Connect (OAuth 2.0) | Steps 1–6 below |
| `saml` | SAML 2.0 | Steps 1–6, plus [step 7](#7-log-in-with-saml-instead-of-openid-connect) |

Roles, user management and step-up MFA work the same with both.

| Page | Access | What it shows |
|------|--------|---------------|
| `/` | public | Welcome page; greets you by name once signed in |
| `/profile` | **requires login** | Your name, email, avatar, roles and all ID token claims (or SAML attributes) |
| `/members` | **`member` or `admin` role** | Members-only page |
| `/admin` | **`admin` role** | Admin-only page |
| `/admin/users` | **`admin` role** | Every user who can sign in, with their roles; edit a user's roles |
| `/admin/users/new` | **`admin` role** | Create a new user and choose their roles |
| `/logout` (POST) | signed in | Ends the local session *and* the Auth0 session |
| `/actuator/health` | public | Health check used by Railway |

## How it works

- `spring-boot-starter-oauth2-client` does the whole OIDC Authorization Code flow.
  Auth0 is configured as a provider in `application.yml` using its issuer URL, so
  endpoints and signing keys are discovered automatically.
- `SecurityConfig` makes `/` public, protects everything else, and adds a logout
  handler that redirects to Auth0's `/v2/logout` so the user is signed out of Auth0 too.
- `Auth0RolesMapper` turns the roles Auth0 puts in the ID token (via a Post-Login
  Action, see [Access levels](#4-access-levels-roles)) into `ROLE_MEMBER` / `ROLE_ADMIN`.
  `SecurityConfig` guards `/members/**` and `/admin/**` with them, and a role
  hierarchy makes `ADMIN` imply `MEMBER`.
- Controllers read the signed-in user as an `AppUser`, which is built from either an
  OIDC ID token or a SAML assertion, and pass its claims to Thymeleaf templates.
- With `AUTH_PROTOCOL=saml`, `spring-security-saml2-service-provider` does the SAML login
  instead, with Auth0 as the identity provider (see [step 7](#7-log-in-with-saml-instead-of-openid-connect)).
- `server.forward-headers-strategy=framework` makes the app trust Railway's
  `X-Forwarded-*` headers, so the redirect URIs it sends to Auth0 use `https://`.

```
src/main/java/com/example/authexample/
├── AuthExampleApplication.java
├── auth/AppUser.java            # the signed-in user, from OIDC or SAML
├── auth/LoginUrls.java          # login / step-up URLs for the active protocol
├── config/SecurityConfig.java   # route protection, OIDC or SAML login, Auth0 logout, role hierarchy
├── config/Auth0RolesMapper.java # OIDC: Auth0 roles claim -> Spring Security roles
├── config/Auth0SamlResponseConverter.java        # SAML: roles attribute -> Spring roles
├── config/SamlStepUpAuthenticationRequestResolver.java # SAML: step-up MFA requests
├── web/HomeController.java      # "/" and "/profile"
├── web/AccessController.java    # "/members", "/admin", "/access-denied"
└── admin/
    ├── Auth0ManagementClient.java  # calls the Auth0 Management API
    └── UserAdminController.java    # "/admin/users": list users, edit roles
auth0/add-roles-to-tokens.js     # Post-Login Action to paste into Auth0
auth0/require-mfa-for-step-up.js # Post-Login Action for step-up MFA
src/main/resources/
├── application.yml              # shared config (from env vars); picks the protocol
├── application-oidc.yml         # OpenID Connect login settings
├── application-saml.yml         # SAML login settings
└── templates/                   # Thymeleaf pages
```

## 1. Set up Auth0

1. Sign up / log in at <https://manage.auth0.com>.
2. **Applications → Applications → Create Application** → choose
   **Regular Web Applications**.
3. On the **Settings** tab note the **Domain**, **Client ID** and **Client Secret**.
4. Fill in these fields (comma-separate local and Railway URLs) and **Save**:

   | Field | Value |
   |-------|-------|
   | Allowed Callback URLs | `http://localhost:8080/login/oauth2/code/auth0, https://YOUR-APP.up.railway.app/login/oauth2/code/auth0` |
   | Allowed Logout URLs | `http://localhost:8080/, https://YOUR-APP.up.railway.app/` |
   | Allowed Web Origins | `http://localhost:8080, https://YOUR-APP.up.railway.app` |

You'll come back and fill in the Railway URL after the first deploy.

## 2. Run locally

Requires Java 21 (the Maven wrapper downloads Maven for you).

```bash
export AUTH0_DOMAIN=dev-xxxxxxxx.us.auth0.com   # no https://, no trailing slash
export AUTH0_CLIENT_ID=...
export AUTH0_CLIENT_SECRET=...
./mvnw spring-boot:run
```

Open <http://localhost:8080>, click **Log in with Auth0**, then visit **Profile**.

Run the tests (no Auth0 tenant needed):

```bash
./mvnw test
```

## 3. Deploy to Railway

The repo includes a `Dockerfile` and `railway.json` (build with Docker, health check
on `/actuator/health`), so there's nothing else to configure.

1. Push this repo to GitHub.
2. In Railway: **New Project → Deploy from GitHub repo** → pick this repo.
3. In the service's **Variables** tab add:
   - `AUTH0_DOMAIN`
   - `AUTH0_CLIENT_ID`
   - `AUTH0_CLIENT_SECRET`

   - `AUTH0_MGMT_CLIENT_ID` and `AUTH0_MGMT_CLIENT_SECRET` (optional, for the
     admin *Users* page, see [User management](#5-user-management-for-admins))

   (Railway sets `PORT` itself; the app listens on it automatically.)
4. **Settings → Networking → Generate Domain** to get a public
   `https://<name>.up.railway.app` URL.
5. Add that URL to the Auth0 **Allowed Callback / Logout URLs / Web Origins**
   (see step 1) and save.
6. Open the Railway URL and log in. 🎉

Or, with the Railway CLI:

```bash
railway init
railway variables --set AUTH0_DOMAIN=... --set AUTH0_CLIENT_ID=... --set AUTH0_CLIENT_SECRET=...
railway up
railway domain
```

## 4. Access levels (roles)

The app has four levels:

| Level | Who | Can open |
|-------|-----|----------|
| Anonymous | anyone | `/` |
| Signed in | any Auth0 user | `/`, `/profile` |
| Member | users with the `member` role | above + `/members` |
| Admin | users with the `admin` role | everything (admin implies member) |

Auth0 doesn't put roles in tokens by default, so there are three things to set up
in the Auth0 dashboard: the roles, who has them, and an Action that adds them to
the ID token.

### 4a. Create the roles

1. **User Management → Roles → + Create Role**.
2. Name: `member`, Description: `Can open the members area` → **Create**.
3. Repeat with Name: `admin`, Description: `Can open the admin area`.

Role names are case-insensitive in the app (`Admin` becomes `ROLE_ADMIN` too).

### 4b. Assign roles to users

1. **User Management → Users** → click a user (log in to the app once first so
   your user exists, or **+ Create User**).
2. Open the **Roles** tab → **Assign Roles** → pick `member` and/or `admin` → **Assign**.

You can also do it from the role's side: **Roles → admin → Users → Add Users**.

### 4c. Add roles to the ID token with an Action

1. **Actions → Library → Create Action → Build from scratch**.
2. Name: `Add roles to tokens`, Trigger: **Login / Post Login**, Runtime: the
   recommended Node version → **Create**.
3. Replace the code with the contents of
   [`auth0/add-roles-to-tokens.js`](auth0/add-roles-to-tokens.js). For OpenID Connect
   logins it adds the roles as a claim in the ID token; for SAML logins it adds them as an
   attribute in the SAML assertion.
4. Click **Deploy**.
5. **Actions → Triggers → post-login**. Drag **Add roles to tokens** from the
   *Custom* panel on the right into the flow between **Start** and **Complete**,
   then click **Apply**.

The claim name is namespaced (a URL) so it can't clash with standard OIDC claims; the
URL doesn't have to exist. If you change it, set the app's `AUTH0_ROLES_CLAIM`
variable to the full claim name (e.g. `https://myapp.example.com/roles`).

### 4d. Try it

1. **Log out** of the app and log back in. Roles are read at login, so changes in
   Auth0 only apply after a fresh login.
2. Open **Profile**: the *Roles* line and the *Your access* table show what you can open,
   and the ID token claims include `https://authexample.demo/roles`.
3. Open **Members** / **Admin**. Without the role you get an *Access denied* page (HTTP 403).

To protect a new page, add a rule in `SecurityConfig`, e.g.
`.requestMatchers("/reports/**").hasRole("ADMIN")`, or put
`@PreAuthorize("hasRole('ADMIN')")` on a controller method (after adding
`@EnableMethodSecurity`). To show or hide parts of a page, use
`sec:authorize="hasRole('ADMIN')"` in a Thymeleaf template.

## 5. User management for admins

Admins can open **Admin → Open user management** (`/admin/users`) to see every user
in your Auth0 tenant (everyone who can sign in), with their roles, last login and
login count, and click a user to tick or untick their roles.

Auth0 calls these groups **roles**: the `member` and `admin` roles from step 4 are
what the page maintains, and any role you add in Auth0 shows up automatically.

The app reads and changes users through the **Auth0 Management API**, which needs
its own credentials: a Machine to Machine (M2M) application. This is separate from
the login application, so the browser-facing app never holds admin powers over your tenant.

### 5a. Create a Machine to Machine application

1. **Applications → Applications → + Create Application**.
2. Name: `authexample user admin`, type **Machine to Machine Applications** → **Create**.
3. When asked which API to authorize, choose **Auth0 Management API**.
4. Under **Permissions**, tick exactly these (use the filter box):

   | Permission | Used for |
   |------------|----------|
   | `read:users` | list users and show a user |
   | `read:roles` | list the roles and a user's roles |
   | `read:role_members` | see who has each role (user list) |
   | `create:role_members` | give a user a role |
   | `delete:role_members` | take a role away |
| `create:users` | create new users |
| `create:user_tickets` | create the "choose your password" link for a new user |

5. Click **Authorize**.
6. On the new app's **Settings** tab, copy the **Client ID** and **Client Secret**.

To change the permissions later: **Applications → APIs → Auth0 Management API →
Machine To Machine Applications**, expand your app with the ⌄ arrow, tick the
permissions and click **Update**.

### 5b. Give the app the credentials

Locally:

```bash
export AUTH0_MGMT_CLIENT_ID=...
export AUTH0_MGMT_CLIENT_SECRET=...
```

On Railway: add both under the service's **Variables** tab. Railway redeploys automatically.

Until they're set, the app still runs; `/admin/users` just shows these setup steps.

### 5c. Use it

1. Log in as a user with the `admin` role → **Admin** → **Open user management**.
2. Click a user, tick/untick roles, **Save roles**.
3. The user gets the new access the **next time they log in**. Their current session
   keeps the old roles until they log out and back in.

### 5d. Create users

1. **Admin → Open user management → + New user**.
2. Enter the email, optionally a name, and tick their roles.
3. Leave **Initial password** blank (recommended) and click **Create user**. The next page
   shows a **one-time link** valid for 7 days. Copy it and send it to the person; they open
   it, choose their own password, and land on the app's home page, ready to log in.
   Opening the link also marks their email as verified. The link is shown only once.
   Alternatively, type an initial password and send it to them yourself. It must meet the
   connection's password policy (Auth0 → Authentication → Database →
   Username-Password-Authentication → Password Policy); if it doesn't, the form shows Auth0's error.

New users are added to the `Username-Password-Authentication` database connection. To
use another one, set `AUTH0_DB_CONNECTION` to its name.

**Only admins should create accounts?** By default anyone can sign up on the Auth0 login
page. To turn that off: **Authentication → Database → Username-Password-Authentication**,
then switch on **Disable Sign Ups**. Admin-created users can still log in.

Notes:
- Admins can't remove their own `admin` role from this page, so you can't
  accidentally lock everyone out. Another admin (or the Auth0 dashboard) can.
- "Users who can access the system" means every user in the tenant. If you have
  several apps in one tenant, all their users appear.
- The page loads members role by role rather than user by user, to stay within the
  Management API rate limits of free Auth0 tenants.

## 6. Step-up MFA when adding a role

Giving someone a role grants them more access, so the app asks the admin to **confirm
with multi-factor authentication (MFA)** before it adds a role on a user's page.
This is called *step-up authentication*. Removing roles doesn't need it.

What the admin sees:

1. They tick a new role and click **Save roles**.
2. If they haven't passed MFA in the last 5 minutes, the app sends them to Auth0:
   - **MFA not required at login** (policy *Never*): the first step-up asks only for an MFA
     code (unless the Auth0 session has expired, e.g. after a long idle period). After that
     the session counts as having done MFA, so later step-ups ask for password and code, as below.
   - **MFA required at login** (policy *Always*): Auth0 asks for the password **and** an MFA
     code. Auth0 counts the MFA done at login as covering the step-up, so the app forces a
     completely new login to get a fresh code.
3. Back in the app, a **Confirm role change** page lists exactly what will be added and
   removed. **Apply changes** saves it; **Cancel** discards it.

How it works:

- The app sends Auth0
  `acr_values=http://schemas.openid.net/pape/policies/2007/06/multi-factor` (MFA wanted).
  If the admin's current login already included MFA (`amr` contains `mfa`), it also sends
  `prompt=login` for a completely new login; otherwise Auth0 reuses the session and skips
  the password. See `StepUpAuthorizationRequestResolver`.
- An Auth0 Action sees that `acr_values`, challenges the user with one of their MFA
  factors (`api.authentication.challengeWithAny`), and adds the claim
  `"https://authexample.demo/step_up_mfa": true` to the ID token. Auth0 only issues the
  token after the challenge is passed, so the claim proves MFA happened in that login.
- The app only adds roles if that claim is present and the token was issued (`iat`) under
  5 minutes ago (`RecentMfa`). It checks again when the change is applied.
  - It doesn't trust `"amr": ["mfa"]` alone: Auth0 also sets that when MFA was done earlier
    in the session, without a new challenge.
  - It doesn't use `auth_time`: without a password step, that can still be the time of
    the original login.
- If the admin comes back from Auth0 without the claim, the app shows a page explaining
  what to check in Auth0, instead of sending them round in a loop.
- While the admin is away at Auth0, the requested change waits in their session.

### 6a. Turn on an MFA factor

1. **Security → Multi-factor Auth**.
2. Enable at least one factor, e.g. **One-time Password** (Google Authenticator, 1Password,
   Authy, etc.) or **Auth0 Guardian** push notifications.
3. Under **Require Multi-factor Auth** choose:
   - **Never**: MFA only for step-up (code only the first time in a session); or
   - **Always**: MFA on every login too, and step-up asks for password and code.

An admin who has never used MFA will be asked to enrol a factor the first time (scan a QR
code with their authenticator app).

### 6b. Add the step-up Action

1. **Actions → Library → Create Action → Build from scratch**.
2. Name: `Require MFA for step-up`, Trigger: **Login / Post Login** → **Create**.
3. Replace the code with the contents of
   [`auth0/require-mfa-for-step-up.js`](auth0/require-mfa-for-step-up.js). When the app
   asks for step-up, it challenges the user with one of their MFA factors
   (`api.authentication.challengeWithAny`, so it asks even if MFA was done earlier) and adds
   `https://authexample.demo/step_up_mfa: true` to the ID token or SAML assertion.
4. **Deploy**.
5. **Actions → Triggers → post-login**: drag **Require MFA for step-up** into the flow
   (before or after **Add roles to tokens**, either works) and **Apply**.

### 6c. Try it

As an admin, open a user, tick a role they don't have and click **Save roles**. You
should be asked for an MFA code (no password), then see the confirmation page. Your
**Profile** page lists the ID token claims; after a step-up it should include
`https://authexample.demo/step_up_mfa: true`.

If you change the claim name in the Action, set `AUTH0_STEP_UP_CLAIM` to match.

To change the 5-minute window, set `AUTH0_STEP_UP_MAX_AGE` (e.g. `10m`, `30s`).

Note: the **New user** form's role checkboxes don't ask for MFA. If you want that too,
create users without roles and add roles from the user's page.

## 7. Log in with SAML instead of OpenID Connect

Set `AUTH_PROTOCOL=saml` and the app logs users in with **SAML 2.0** instead. Auth0 is
the SAML identity provider (IdP) through the application's **SAML2 Web App** add-on; the
app is the service provider (SP). The same Auth0 application, users, roles and Actions are
used; only the login protocol changes.

| | OpenID Connect | SAML |
|---|---|---|
| Login URL in the app | `/oauth2/authorization/auth0` | `/saml2/authenticate/auth0` |
| Auth0 sends the app | an ID token (JWT), via a code exchange | a signed SAML assertion, posted by the browser |
| Auth0 sends it to | `/login/oauth2/code/auth0` | `/login/saml2/sso/auth0` |
| Roles arrive as | ID token claim | SAML attribute (same name) |
| Step-up MFA request | `acr_values=...multi-factor`, `prompt=login` | `mfa=1` on Auth0's SAML URL, `ForceAuthn="true"` |
| Client secret needed | yes | no |

### 7a. Turn on the SAML2 Web App add-on

1. **Applications → Applications →** your app **→ Addons** tab → **SAML2 Web App** → switch it on.
2. On its **Settings** tab:
   - **Application Callback URL**: `https://YOUR-APP.up.railway.app/login/saml2/sso/auth0`
     (where Auth0 posts the SAML response).
   - **Settings** box: replace the JSON with
     ```json
     {
       "audience": "https://YOUR-APP.up.railway.app/saml2/service-provider-metadata/auth0"
     }
     ```
     The audience must equal the app's SAML entity ID; that URL also serves the app's SAML
     metadata, so you can open it to check.
3. Click **Enable** (or **Save**).
4. On the app's **Settings** tab, also add the callback URL from step 2 to **Allowed Callback URLs**.
   **Allowed Logout URLs** stays as in step 1 (logout uses Auth0's `/v2/logout` in both modes).

For local testing, use `http://localhost:8080/...` for both URLs instead (or add a second
Auth0 application for local use, since the add-on takes one callback URL).

The app downloads Auth0's SAML metadata (its login URL and the certificate that signs
assertions) at startup from `https://AUTH0_DOMAIN/samlp/metadata/AUTH0_CLIENT_ID`, so there is
nothing to copy by hand.

### 7b. Update the Actions

Paste the latest [`auth0/add-roles-to-tokens.js`](auth0/add-roles-to-tokens.js) and
[`auth0/require-mfa-for-step-up.js`](auth0/require-mfa-for-step-up.js) into their Actions
and **Deploy**. For SAML logins they use `api.samlResponse.setAttribute` instead of
`api.idToken.setCustomClaim`, and also send `https://authexample.demo/amr` (how the user
logged in, e.g. `pwd`, `mfa`), because SAML has no standard `amr`.

### 7c. Switch the app to SAML

Set `AUTH_PROTOCOL=saml` (Railway → **Variables**, or `export AUTH_PROTOCOL=saml` locally)
and restart. `AUTH0_CLIENT_SECRET` isn't needed in SAML mode. Set `AUTH_PROTOCOL=oidc`
(or remove it) to switch back; the add-on can stay on.

The header and home page show which protocol is active, and **Profile** lists the SAML
assertion attributes instead of ID token claims.

Things to know:

- **Session cookie:** in SAML mode the session cookie is `SameSite=None; Secure`, because
  Auth0 posts the SAML response from its own site and browsers otherwise leave the cookie
  out. That needs HTTPS, which Railway provides; browsers also allow it on `http://localhost`.
- **User ID:** Auth0's default SAML NameID is the user ID (e.g. `auth0|123`), which the
  admin pages rely on (e.g. to stop admins removing their own admin role). Don't change the
  add-on's `nameIdentifierProbes`.
- **Not tested against a real tenant yet:** the app's SAML handling is covered by tests
  that use a stand-in IdP with real signed assertions, but two Auth0 behaviours are
  assumptions until tried: that the step-up Action sees `mfa=1` in `event.request.query`,
  and that Auth0 honours `ForceAuthn`. If adding a role in SAML mode shows *MFA check
  didn't happen*, check the `Step-up check for` log line.

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| App fails at startup with `Could not resolve placeholder 'AUTH0_DOMAIN'` | Set the three `AUTH0_*` variables. |
| App fails at startup with an issuer / discovery error | `AUTH0_DOMAIN` must be just the host, e.g. `dev-abc.us.auth0.com`. |
| Auth0 shows *Callback URL mismatch* | Add `https://<your-domain>/login/oauth2/code/auth0` exactly to Allowed Callback URLs. |
| Callback URL starts with `http://` on Railway | Make sure `server.forward-headers-strategy: framework` is still in `application.yml`. |
| Logout shows an Auth0 error page | Add `https://<your-domain>/` to Allowed Logout URLs. |
| Profile says *Roles: none* although roles are assigned | Check the Action is **deployed** and in the **post-login** flow, then log out and back in. |
| User management shows *Auth0 returned an error* 401 | `AUTH0_MGMT_CLIENT_ID` / `AUTH0_MGMT_CLIENT_SECRET` are wrong, or the M2M app isn't authorized for the Management API. |
| User management shows *Auth0 returned an error* 403 *Insufficient scope* | Add the missing permission from 5a to the M2M app. |
| *The user already exists.* when creating a user | That email already has an account; find it in the user list. |
| *PasswordStrengthError* when creating a user | Pick a stronger password, or leave it blank to send a setup link. |
| *Insufficient scope ... create:users* / *create:user_tickets* | Add the two newer permissions from 5a to the M2M app. |
| Adding a role shows *MFA check didn't happen* | The step-up Action isn't the latest version, isn't deployed, or isn't in the post-login flow; or no MFA factor is enabled (6a, 6b). |
| Auth0 asks for the password during step-up | Their Auth0 session had expired; that's expected. |
| App fails at startup: *AUTH_PROTOCOL must be 'oidc' or 'saml'* | Fix the `AUTH_PROTOCOL` value. |
| SAML mode fails at startup loading metadata | The SAML2 Web App add-on isn't enabled, or `AUTH0_DOMAIN` / `AUTH0_CLIENT_ID` is wrong (the app loads `https://AUTH0_DOMAIN/samlp/metadata/AUTH0_CLIENT_ID`). |
| SAML login: Auth0 error about the callback or audience | Check 7a: callback `.../login/saml2/sso/auth0`, audience `.../saml2/service-provider-metadata/auth0`, both with the app's real https URL. |
| SAML login loops back to Auth0, or lands on an error page after login | The session cookie isn't coming back with Auth0's POST; the app must be on HTTPS (or `http://localhost`). |
| SAML login works but Profile shows no roles | The roles Action isn't the latest version (7b). |
| Roles changed but the user still has old access | They need to log out and back in. |
| Roles claim is in the token but still *none* | The claim name must equal `AUTH0_ROLES_CLAIM` (default `https://authexample.demo/roles`). |
