package com.example.authexample;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;

class AuthProtocolTests {

    @Test
    void unknownProtocolStopsTheAppWithAClearMessage() {
        assertThatThrownBy(() -> new SpringApplicationBuilder(AuthExampleApplication.class)
                .web(WebApplicationType.NONE)
                .properties("AUTH_PROTOCOL=sam1", "AUTH0_DOMAIN=example.auth0.com", "AUTH0_CLIENT_ID=test-client")
                .run().close())
            .hasRootCauseMessage("AUTH_PROTOCOL must be 'oidc' or 'saml', not 'sam1'");
    }
}
