package com.example.authexample.config;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.security.saml2.provider.service.authentication.AbstractSaml2AuthenticationRequest;
import org.springframework.security.saml2.provider.service.authentication.Saml2PostAuthenticationRequest;
import org.springframework.security.saml2.provider.service.authentication.Saml2RedirectAuthenticationRequest;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import org.springframework.security.saml2.provider.service.web.authentication.OpenSaml4AuthenticationRequestResolver;
import org.springframework.security.saml2.provider.service.web.authentication.Saml2AuthenticationRequestResolver;
import org.springframework.web.util.UriComponentsBuilder;

import com.example.authexample.auth.LoginUrls;

/**
 * Builds the SAML AuthnRequest sent to Auth0. The SAML counterpart of
 * {@link StepUpAuthorizationRequestResolver}: for a step-up login
 * ({@code /saml2/authenticate/auth0?mfa}) it
 * <ul>
 *   <li>adds {@code mfa=1} to Auth0's SAML login URL, which the step-up Action reads from
 *       {@code event.request.query} (SAML has no {@code acr_values}), and</li>
 *   <li>for {@code ?mfa=login}, sets {@code ForceAuthn="true"} on the AuthnRequest so Auth0
 *       runs a completely new login, like OIDC's {@code prompt=login}.</li>
 * </ul>
 */
public class SamlStepUpAuthenticationRequestResolver implements Saml2AuthenticationRequestResolver {

    private final OpenSaml4AuthenticationRequestResolver defaults;
    private final RelyingPartyRegistrationRepository relyingParties;

    public SamlStepUpAuthenticationRequestResolver(RelyingPartyRegistrationRepository relyingParties) {
        this.relyingParties = relyingParties;
        this.defaults = new OpenSaml4AuthenticationRequestResolver(relyingParties);
        this.defaults.setAuthnRequestCustomizer(context -> {
            if (LoginUrls.isFreshLogin(context.getRequest())) {
                context.getAuthnRequest().setForceAuthn(true);
            }
        });
    }

    @Override
    @SuppressWarnings("unchecked")
    public <T extends AbstractSaml2AuthenticationRequest> T resolve(HttpServletRequest request) {
        T authnRequest = defaults.resolve(request);
        if (authnRequest == null || !LoginUrls.isStepUp(request)) {
            return authnRequest;
        }
        RelyingPartyRegistration registration =
            relyingParties.findByRegistrationId(authnRequest.getRelyingPartyRegistrationId());
        String stepUpUri = UriComponentsBuilder.fromUriString(authnRequest.getAuthenticationRequestUri())
            .queryParam(LoginUrls.STEP_UP_PARAMETER, "1")
            .toUriString();

        // The request objects are immutable, so rebuild the same request with the new URL.
        if (authnRequest instanceof Saml2RedirectAuthenticationRequest redirect) {
            return (T) Saml2RedirectAuthenticationRequest.withRelyingPartyRegistration(registration)
                .samlRequest(redirect.getSamlRequest())
                .relayState(redirect.getRelayState())
                .sigAlg(redirect.getSigAlg())
                .signature(redirect.getSignature())
                .id(redirect.getId())
                .authenticationRequestUri(stepUpUri)
                .build();
        }
        Saml2PostAuthenticationRequest post = (Saml2PostAuthenticationRequest) authnRequest;
        return (T) Saml2PostAuthenticationRequest.withRelyingPartyRegistration(registration)
            .samlRequest(post.getSamlRequest())
            .relayState(post.getRelayState())
            .id(post.getId())
            .authenticationRequestUri(stepUpUri)
            .build();
    }
}
