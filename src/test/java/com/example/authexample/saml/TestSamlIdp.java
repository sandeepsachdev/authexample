package com.example.authexample.saml;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import javax.xml.namespace.QName;

import org.opensaml.core.xml.XMLObject;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.core.xml.schema.XSString;
import org.opensaml.saml.saml2.core.Assertion;
import org.opensaml.saml.saml2.core.Attribute;
import org.opensaml.saml.saml2.core.AttributeStatement;
import org.opensaml.saml.saml2.core.AttributeValue;
import org.opensaml.saml.saml2.core.Audience;
import org.opensaml.saml.saml2.core.AudienceRestriction;
import org.opensaml.saml.saml2.core.AuthnContext;
import org.opensaml.saml.saml2.core.AuthnContextClassRef;
import org.opensaml.saml.saml2.core.AuthnStatement;
import org.opensaml.saml.saml2.core.Conditions;
import org.opensaml.saml.saml2.core.Issuer;
import org.opensaml.saml.saml2.core.NameID;
import org.opensaml.saml.saml2.core.Response;
import org.opensaml.saml.saml2.core.Status;
import org.opensaml.saml.saml2.core.StatusCode;
import org.opensaml.saml.saml2.core.Subject;
import org.opensaml.saml.saml2.core.SubjectConfirmation;
import org.opensaml.saml.saml2.core.SubjectConfirmationData;
import org.opensaml.security.x509.BasicX509Credential;
import org.opensaml.xmlsec.SignatureSigningParameters;
import org.opensaml.xmlsec.signature.support.SignatureConstants;
import org.opensaml.xmlsec.signature.support.SignatureSupport;
import org.springframework.security.saml2.core.OpenSamlInitializationService;
import org.springframework.security.saml2.core.Saml2X509Credential;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;
import org.springframework.security.saml2.provider.service.registration.Saml2MessageBinding;

import net.shibboleth.utilities.java.support.xml.SerializeSupport;

/**
 * A stand-in for Auth0's SAML identity provider in tests: the relying-party registration
 * the app would normally load from Auth0's metadata, and signed SAML responses like the
 * ones Auth0 posts back after login.
 */
public final class TestSamlIdp {

    public static final String IDP_ENTITY_ID = "urn:example.auth0.com";
    public static final String SSO_URL = "https://example.auth0.com/samlp/test-client";
    public static final String SP_ENTITY_ID = "http://localhost/saml2/service-provider-metadata/auth0";
    public static final String ACS_URL = "http://localhost/login/saml2/sso/auth0";

    static {
        OpenSamlInitializationService.initialize();
    }

    private TestSamlIdp() {
    }

    public static RelyingPartyRegistration registration() {
        return RelyingPartyRegistration.withRegistrationId("auth0")
            .entityId("{baseUrl}/saml2/service-provider-metadata/{registrationId}")
            .assertionConsumerServiceLocation("{baseUrl}/login/saml2/sso/{registrationId}")
            .assertingPartyMetadata(idp -> idp
                .entityId(IDP_ENTITY_ID)
                .singleSignOnServiceLocation(SSO_URL)
                .singleSignOnServiceBinding(Saml2MessageBinding.REDIRECT)
                .wantAuthnRequestsSigned(false)
                .verificationX509Credentials(c -> c.add(Saml2X509Credential.verification(certificate("idp.crt")))))
            .build();
    }

    /** A SAMLResponse form value signed by the test IdP, as Auth0 would post it. */
    public static String signedResponse(String nameId, Map<String, List<String>> attributes) {
        return encodedResponse(nameId, attributes, privateKey("idp.key"));
    }

    /** The same, but signed with a key the app doesn't trust. */
    public static String responseSignedByAttacker(String nameId, Map<String, List<String>> attributes) {
        return encodedResponse(nameId, attributes, privateKey("attacker.key"));
    }

    private static String encodedResponse(String nameId, Map<String, List<String>> attributes, PrivateKey key) {
        Instant now = Instant.now();
        Assertion assertion = build(Assertion.DEFAULT_ELEMENT_NAME);
        assertion.setID("_" + UUID.randomUUID());
        assertion.setIssueInstant(now);
        assertion.setIssuer(issuer());

        Subject subject = build(Subject.DEFAULT_ELEMENT_NAME);
        NameID id = build(NameID.DEFAULT_ELEMENT_NAME);
        id.setValue(nameId);
        subject.setNameID(id);
        SubjectConfirmation confirmation = build(SubjectConfirmation.DEFAULT_ELEMENT_NAME);
        confirmation.setMethod(SubjectConfirmation.METHOD_BEARER);
        SubjectConfirmationData data = build(SubjectConfirmationData.DEFAULT_ELEMENT_NAME);
        data.setRecipient(ACS_URL);
        data.setNotOnOrAfter(now.plusSeconds(300));
        confirmation.setSubjectConfirmationData(data);
        subject.getSubjectConfirmations().add(confirmation);
        assertion.setSubject(subject);

        Conditions conditions = build(Conditions.DEFAULT_ELEMENT_NAME);
        conditions.setNotBefore(now.minusSeconds(60));
        conditions.setNotOnOrAfter(now.plusSeconds(300));
        AudienceRestriction restriction = build(AudienceRestriction.DEFAULT_ELEMENT_NAME);
        Audience audience = build(Audience.DEFAULT_ELEMENT_NAME);
        audience.setURI(SP_ENTITY_ID);
        restriction.getAudiences().add(audience);
        conditions.getAudienceRestrictions().add(restriction);
        assertion.setConditions(conditions);

        AuthnStatement authn = build(AuthnStatement.DEFAULT_ELEMENT_NAME);
        authn.setAuthnInstant(now);
        authn.setSessionIndex("_session");
        AuthnContext context = build(AuthnContext.DEFAULT_ELEMENT_NAME);
        AuthnContextClassRef classRef = build(AuthnContextClassRef.DEFAULT_ELEMENT_NAME);
        classRef.setURI(AuthnContext.UNSPECIFIED_AUTHN_CTX);
        context.setAuthnContextClassRef(classRef);
        authn.setAuthnContext(context);
        assertion.getAuthnStatements().add(authn);

        AttributeStatement statement = build(AttributeStatement.DEFAULT_ELEMENT_NAME);
        attributes.forEach((name, values) -> {
            Attribute attribute = build(Attribute.DEFAULT_ELEMENT_NAME);
            attribute.setName(name);
            for (String value : values) {
                XSString xs = (XSString) XMLObjectProviderRegistrySupport.getBuilderFactory()
                    .getBuilder(XSString.TYPE_NAME).buildObject(AttributeValue.DEFAULT_ELEMENT_NAME, XSString.TYPE_NAME);
                xs.setValue(value);
                attribute.getAttributeValues().add(xs);
            }
            statement.getAttributes().add(attribute);
        });
        assertion.getAttributeStatements().add(statement);
        sign(assertion, key);

        Response response = build(Response.DEFAULT_ELEMENT_NAME);
        response.setID("_" + UUID.randomUUID());
        response.setIssueInstant(now);
        response.setDestination(ACS_URL);
        response.setIssuer(issuer());
        Status status = build(Status.DEFAULT_ELEMENT_NAME);
        StatusCode code = build(StatusCode.DEFAULT_ELEMENT_NAME);
        code.setValue(StatusCode.SUCCESS);
        status.setStatusCode(code);
        response.setStatus(status);
        response.getAssertions().add(assertion);

        try {
            String xml = SerializeSupport.nodeToString(XMLObjectProviderRegistrySupport.getMarshallerFactory()
                .getMarshaller(response).marshall(response));
            return Base64.getEncoder().encodeToString(xml.getBytes(StandardCharsets.UTF_8));
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    private static Issuer issuer() {
        Issuer issuer = build(Issuer.DEFAULT_ELEMENT_NAME);
        issuer.setValue(IDP_ENTITY_ID);
        return issuer;
    }

    private static void sign(Assertion assertion, PrivateKey key) {
        SignatureSigningParameters parameters = new SignatureSigningParameters();
        parameters.setSigningCredential(new BasicX509Credential(certificate("idp.crt"), key));
        parameters.setSignatureAlgorithm(SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256);
        parameters.setSignatureReferenceDigestMethod(SignatureConstants.ALGO_ID_DIGEST_SHA256);
        parameters.setSignatureCanonicalizationAlgorithm(SignatureConstants.ALGO_ID_C14N_EXCL_OMIT_COMMENTS);
        try {
            SignatureSupport.signObject(assertion, parameters);
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    @SuppressWarnings("unchecked")
    private static <T extends XMLObject> T build(QName name) {
        return (T) XMLObjectProviderRegistrySupport.getBuilderFactory().getBuilder(name).buildObject(name);
    }

    private static X509Certificate certificate(String file) {
        try (InputStream in = resource(file)) {
            return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    private static PrivateKey privateKey(String file) {
        try (InputStream in = resource(file)) {
            String pem = new String(in.readAllBytes(), StandardCharsets.US_ASCII)
                .replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");
            return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(pem)));
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    private static InputStream resource(String file) throws IOException {
        InputStream in = TestSamlIdp.class.getResourceAsStream("/saml/" + file);
        if (in == null) {
            throw new IOException("Missing test resource /saml/" + file);
        }
        return new ByteArrayInputStream(in.readAllBytes());
    }
}
