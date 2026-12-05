package com.example.authexample.saml;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * The shipped application-saml.yml, with Auth0's metadata read from a local copy instead of
 * https://DOMAIN/samlp/metadata/CLIENT_ID: checks the settings Spring Boot builds from it.
 */
@SpringBootTest(properties = {
    "AUTH_PROTOCOL=saml",
    "AUTH0_DOMAIN=example.auth0.com",
    "AUTH0_CLIENT_ID=test-client",
    "spring.security.saml2.relyingparty.registration.auth0.assertingparty.metadata-uri=classpath:saml/auth0-metadata.xml"
})
@AutoConfigureMockMvc
class SamlConfigurationTests {

    @Autowired
    RelyingPartyRegistrationRepository relyingParties;

    @Autowired
    MockMvc mvc;

    @Test
    void readsAuth0MetadataAndUsesTheDocumentedUrls() {
        RelyingPartyRegistration registration = relyingParties.findByRegistrationId("auth0");

        assertThat(registration.getEntityId()).isEqualTo("{baseUrl}/saml2/service-provider-metadata/{registrationId}");
        assertThat(registration.getAssertionConsumerServiceLocation()).isEqualTo("{baseUrl}/login/saml2/sso/{registrationId}");
        assertThat(registration.getAssertingPartyMetadata().getEntityId()).isEqualTo("urn:example.auth0.com");
        assertThat(registration.getAssertingPartyMetadata().getSingleSignOnServiceLocation())
            .isEqualTo("https://example.auth0.com/samlp/test-client");
        assertThat(registration.getAssertingPartyMetadata().getVerificationX509Credentials()).hasSize(1);
        assertThat(registration.getAssertingPartyMetadata().getWantAuthnRequestsSigned()).isFalse();
    }

    @Test
    void loginRedirectsToAuth0WithoutNeedingASigningKey() throws Exception {
        String location = mvc.perform(get("/saml2/authenticate/auth0"))
            .andExpect(status().is3xxRedirection())
            .andReturn().getResponse().getRedirectedUrl();

        assertThat(location).startsWith("https://example.auth0.com/samlp/test-client?SAMLRequest=")
            .doesNotContain("Signature=");
    }

    @Test
    void acceptsAssertionsSignedWithTheCertificateFromAuth0Metadata() throws Exception {
        var login = mvc.perform(post("/login/saml2/sso/auth0")
                .param("SAMLResponse", TestSamlIdp.signedResponse("auth0|ada",
                    Map.of("https://authexample.demo/roles", List.of("member")))))
            .andExpect(status().is3xxRedirection())
            .andReturn();

        MockHttpSession session = (MockHttpSession) login.getRequest().getSession();
        mvc.perform(get("/members").session(session)).andExpect(status().isOk());
        mvc.perform(get("/admin").session(session)).andExpect(status().isForbidden());
    }
}
