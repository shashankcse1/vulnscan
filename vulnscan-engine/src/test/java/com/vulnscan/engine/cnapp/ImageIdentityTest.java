package com.vulnscan.engine.cnapp;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ImageIdentityTest {

    @Test
    void parsesEcrWithDigest() {
        var ref = ImageIdentity.parse(
                "123456789012.dkr.ecr.us-east-1.amazonaws.com/api@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assertTrue(ref.isPresent());
        assertEquals("aws", ref.get().provider());
        assertEquals("api", ref.get().repository());
        assertEquals("sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ref.get().digest());
        assertEquals("123456789012", ref.get().account());
    }

    @Test
    void parsesAcrAndGar() {
        var acr = ImageIdentity.parse("myreg.azurecr.io/payments:1.2.3@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        assertTrue(acr.isPresent());
        assertEquals("azure", acr.get().provider());
        assertEquals("payments", acr.get().repository());

        var gar = ImageIdentity.parse(
                "us-docker.pkg.dev/my-proj/repo/svc:latest@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc");
        assertTrue(gar.isPresent());
        assertEquals("gcp", gar.get().provider());
        assertEquals("sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                gar.get().digest());
    }

    @Test
    void extractsBareDigest() {
        assertEquals("sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
                ImageIdentity.extractDigest(
                        "image sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd found")
                        .orElse(""));
    }
}
