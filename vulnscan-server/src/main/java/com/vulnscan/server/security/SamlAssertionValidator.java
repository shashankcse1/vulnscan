package com.vulnscan.server.security;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Validates SAML Response/Assertion XML signatures against the configured IdP certificate
 * and basic temporal/audience constraints.
 */
public final class SamlAssertionValidator {

    private static final Pattern NOT_ON_OR_AFTER = Pattern.compile(
            "NotOnOrAfter\\s*=\\s*\"([^\"]+)\"", Pattern.CASE_INSENSITIVE);
    private static final Pattern AUDIENCE = Pattern.compile(
            "<(?:saml2?:)?Audience>([^<]+)</(?:saml2?:)?Audience>", Pattern.CASE_INSENSITIVE);
    private static final Pattern RECIPIENT = Pattern.compile(
            "Recipient\\s*=\\s*\"([^\"]+)\"", Pattern.CASE_INSENSITIVE);

    private SamlAssertionValidator() {
    }

    public static void validateSigned(String xml, String certPem, String expectedAudience, String expectedAcs) {
        if (certPem == null || certPem.isBlank()) {
            throw new IllegalArgumentException("SAML certificate required for signature validation");
        }
        if (xml == null || !xml.contains("Signature")) {
            throw new IllegalArgumentException("Signed SAML assertion required");
        }
        try {
            PublicKey key = loadPublicKey(certPem);
            Document doc = parse(xml);
            NodeList signatures = doc.getElementsByTagNameNS(XMLSignature.XMLNS, "Signature");
            if (signatures.getLength() == 0) {
                signatures = doc.getElementsByTagName("Signature");
            }
            if (signatures.getLength() == 0) {
                throw new IllegalArgumentException("SAMLResponse missing XML Signature element");
            }
            XMLSignatureFactory factory = XMLSignatureFactory.getInstance("DOM");
            boolean anyValid = false;
            for (int i = 0; i < signatures.getLength(); i++) {
                Element sigEl = (Element) signatures.item(i);
                DOMValidateContext ctx = new DOMValidateContext(key, sigEl);
                ctx.setProperty("org.jcp.xml.dsig.secureValidation", Boolean.TRUE);
                XMLSignature signature = factory.unmarshalXMLSignature(ctx);
                if (signature.validate(ctx)) {
                    anyValid = true;
                    break;
                }
            }
            if (!anyValid) {
                throw new IllegalArgumentException("SAML XML Signature validation failed");
            }
            validateConditions(xml, expectedAudience, expectedAcs);
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("SAML validation error: " + e.getMessage(), e);
        }
    }

    public static void validateConditions(String xml, String expectedAudience, String expectedAcs) {
        Matcher m = NOT_ON_OR_AFTER.matcher(xml);
        if (m.find()) {
            Instant expiry = Instant.parse(m.group(1));
            if (Instant.now().isAfter(expiry)) {
                throw new IllegalArgumentException("SAML assertion expired (NotOnOrAfter)");
            }
        }
        if (expectedAudience != null && !expectedAudience.isBlank()) {
            Matcher am = AUDIENCE.matcher(xml);
            boolean matched = false;
            while (am.find()) {
                if (expectedAudience.equals(am.group(1).trim())) {
                    matched = true;
                    break;
                }
            }
            if (!matched && xml.contains("Audience")) {
                throw new IllegalArgumentException("SAML Audience mismatch");
            }
        }
        if (expectedAcs != null && !expectedAcs.isBlank()) {
            Matcher rm = RECIPIENT.matcher(xml);
            if (rm.find() && !expectedAcs.equals(rm.group(1).trim())) {
                throw new IllegalArgumentException("SAML Recipient mismatch");
            }
        }
    }

    private static PublicKey loadPublicKey(String certPem) throws Exception {
        String normalized = certPem
                .replace("-----BEGIN CERTIFICATE-----", "")
                .replace("-----END CERTIFICATE-----", "")
                .replaceAll("\\s+", "");
        byte[] der = Base64.getDecoder().decode(normalized);
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(der));
        return cert.getPublicKey();
    }

    private static Document parse(String xml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
        dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        dbf.setExpandEntityReferences(false);
        return dbf.newDocumentBuilder()
                .parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
    }
}
