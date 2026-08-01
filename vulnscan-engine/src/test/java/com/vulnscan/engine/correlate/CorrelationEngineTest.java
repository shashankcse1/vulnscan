package com.vulnscan.engine.correlate;

import com.vulnscan.core.domain.Exposure;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.config.VulnScanProperties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CorrelationEngineTest {

    private CorrelationEngine engine;

    @BeforeEach
    void setUp() {
        VulnScanProperties props = new VulnScanProperties();
        props.setAirGap(true);
        ThreatIntelService intel = new ThreatIntelService(props);
        engine = new CorrelationEngine(intel, new AttackPathGraph(), new CorrelationRuleLoader());
    }

    @Test
    void correlatesUnprotectedApiWithSecret() {
        List<FindingDraft> in = new ArrayList<>();
        in.add(new FindingDraft().setCategory(FindingCategory.ZERO_TRUST)
                .setSubCategory("ZT_UNPROTECTED_API").setSeverity(Severity.CRITICAL).setTitle("open api")
                .setFingerprint("zt1"));
        in.add(new FindingDraft().setCategory(FindingCategory.SECRET)
                .setSeverity(Severity.HIGH).setTitle("secret").setFingerprint("sec1"));
        List<FindingDraft> out = engine.correlate(in);
        assertTrue(out.stream().anyMatch(f -> f.getCategory() == FindingCategory.CORRELATION));
        assertEquals("corr|unprotected-api|secret",
                out.stream().filter(f -> "TOXIC_COMBO".equals(f.getSubCategory())
                                && f.getTitle().contains("Unprotected API"))
                        .findFirst().orElseThrow().getFingerprint());
    }

    @Test
    void fingerprintsAreStable() {
        List<FindingDraft> in = List.of(
                new FindingDraft().setCategory(FindingCategory.NETWORK).setSeverity(Severity.HIGH)
                        .setTitle("LoadBalancer open").setExposure(Exposure.PUBLIC).setFingerprint("n1"),
                new FindingDraft().setCategory(FindingCategory.ZERO_TRUST)
                        .setSubCategory("ZT_UNPROTECTED_API").setSeverity(Severity.CRITICAL).setTitle("api")
                        .setFingerprint("z1")
        );
        String a = engine.correlate(new ArrayList<>(in)).stream()
                .filter(f -> "TOXIC_COMBO".equals(f.getSubCategory()))
                .findFirst().orElseThrow().getFingerprint();
        String b = engine.correlate(new ArrayList<>(in)).stream()
                .filter(f -> "TOXIC_COMBO".equals(f.getSubCategory()))
                .findFirst().orElseThrow().getFingerprint();
        assertEquals(a, b);
        assertFalse(a.contains("null"));
    }

    @Test
    void correlatesFalcoAlertWithPublicExposure() {
        List<FindingDraft> in = new ArrayList<>();
        in.add(new FindingDraft().setCategory(FindingCategory.NETWORK).setSeverity(Severity.HIGH)
                .setTitle("LoadBalancer open").setExposure(Exposure.PUBLIC).setFingerprint("n1"));
        in.add(new FindingDraft().setCategory(FindingCategory.AGENT_GAP)
                .setSubCategory("FALCO_ALERT").setSeverity(Severity.CRITICAL)
                .setTitle("Falco alert").setRawTool("falco").setFingerprint("f1"));
        List<FindingDraft> out = engine.correlate(in);
        assertTrue(out.stream().anyMatch(f -> "corr|falco-public".equals(f.getFingerprint())));
    }

    @Test
    void marksKevCves() {
        FindingDraft f = new FindingDraft().setCveId("CVE-2021-44228").setCategory(FindingCategory.SCA)
                .setSeverity(Severity.CRITICAL).setTitle("log4j");
        engine.correlate(new ArrayList<>(List.of(f)));
        assertTrue(f.isKev());
        assertEquals(0.9, f.getEpss());
    }

    @Test
    void buildsAttackPaths() {
        List<FindingDraft> in = new ArrayList<>();
        in.add(new FindingDraft().setCategory(FindingCategory.ZERO_TRUST).setSubCategory("ZT_CLOUD_PUBLIC_EDGE")
                .setSeverity(Severity.HIGH).setExposure(Exposure.PUBLIC).setTitle("public LB").setFingerprint("e1"));
        in.add(new FindingDraft().setCategory(FindingCategory.SECRET).setSeverity(Severity.CRITICAL)
                .setTitle("aws key").setFingerprint("p1"));
        in.add(new FindingDraft().setCategory(FindingCategory.SCA).setSeverity(Severity.CRITICAL)
                .setTitle("rce cve").setCveId("CVE-2021-44228").setFingerprint("i1"));
        AttackPathGraph.Graph g = engine.attackPaths(in);
        assertTrue(g.pathCount() > 0);
        assertFalse(g.nodes().isEmpty());
    }
}
