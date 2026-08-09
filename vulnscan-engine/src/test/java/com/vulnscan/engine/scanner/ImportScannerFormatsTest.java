package com.vulnscan.engine.scanner;

import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.engine.config.VulnScanProperties;
import com.vulnscan.engine.external.CheckovRunner;
import com.vulnscan.engine.external.GrypeRunner;
import com.vulnscan.engine.external.KubeBenchRunner;
import com.vulnscan.engine.external.KubeHunterCatalogSyncService;
import com.vulnscan.engine.external.KubeHunterRunner;
import com.vulnscan.engine.external.KubescapeCatalogSyncService;
import com.vulnscan.engine.external.ProcessRunner;
import com.vulnscan.engine.external.ProwlerRunner;
import com.vulnscan.engine.external.TrivyJsonParser;
import com.vulnscan.engine.importfmt.ImportParserRegistry;
import com.vulnscan.engine.runtime.RuntimeIngestService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.ObjectProvider;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class ImportScannerFormatsTest {

    @TempDir Path tmp;

    @Test
    void importsProwlerJson() throws Exception {
        ProwlerRunner prowler = mock(ProwlerRunner.class);
        when(prowler.parseJson(anyString())).thenReturn(List.of(
                new FindingDraft().setTitle("prowler fail").setSubCategory("CSPM_PROWLER")));
        ImportScanner scanner = scanner(prowler, mock(KubeBenchRunner.class), mock(RuntimeIngestService.class));
        Path f = tmp.resolve("p.json");
        Files.writeString(f, "[{\"CheckID\":\"x\",\"Status\":\"FAIL\"}]");
        var result = scanner.scan(new ScanRequest(UUID.randomUUID(), f.toString(), Map.of("format", "prowler")));
        assertTrue(result.findings().stream().anyMatch(d -> "CSPM_PROWLER".equals(d.getSubCategory())));
    }

    @Test
    void importsFalcoAsFindings() throws Exception {
        RuntimeIngestService runtime = mock(RuntimeIngestService.class);
        when(runtime.ingestFalco(any())).thenReturn(Map.of("ingested", 1, "criticalOrHigh", 1, "correlatedHosts", 0));
        when(runtime.issueCues(30)).thenReturn(List.of(Map.of(
                "title", "Public compute + Falco alert: api-host",
                "severity", "CRITICAL",
                "assetId", "x")));
        ImportScanner scanner = scanner(mock(ProwlerRunner.class), mock(KubeBenchRunner.class), runtime);
        Path f = tmp.resolve("falco.json");
        Files.writeString(f, "{\"events\":[{\"rule\":\"r\",\"priority\":\"Critical\",\"hostname\":\"api-host\"}]}");
        var result = scanner.scan(new ScanRequest(UUID.randomUUID(), f.toString(), Map.of("format", "falco")));
        assertTrue(result.findings().stream().anyMatch(d -> "FALCO_ALERT".equals(d.getSubCategory())));
    }

    @Test
    void importsKubescapeZapOpenvas() throws Exception {
        ImportScanner scanner = scanner(mock(ProwlerRunner.class), mock(KubeBenchRunner.class),
                mock(RuntimeIngestService.class));
        Path kubescape = tmp.resolve("kubescape.json");
        Files.writeString(kubescape, """
                {"results":[{"resourceID":"deploy/api","controls":[
                  {"controlID":"C-0012","name":"secrets","status":{"status":"failed"},"severity":"High"}]}]}
                """);
        var ks = scanner.scan(new ScanRequest(UUID.randomUUID(), kubescape.toString(), Map.of("format", "kubescape")));
        assertTrue(ks.findings().stream().anyMatch(d -> "K8S_KUBESCAPE".equals(d.getSubCategory())));

        Path zap = tmp.resolve("zap.json");
        Files.writeString(zap, """
                {"site":[{"@name":"https://x","alerts":[{"pluginid":"40012","alert":"XSS","riskcode":"3",
                  "riskdesc":"High","cweid":"79","instances":[{"uri":"https://x/a"}]}]}]}
                """);
        var z = scanner.scan(new ScanRequest(UUID.randomUUID(), zap.toString(), Map.of("format", "zap")));
        assertTrue(z.findings().stream().anyMatch(d -> "ZAP_IMPORT".equals(d.getSubCategory())));

        Path ov = tmp.resolve("openvas.json");
        Files.writeString(ov, """
                {"results":[{"name":"Weak SSH","severity":"5.0","host":"10.0.0.1","port":"22/tcp",
                  "nvt":{"oid":"1.2.3","cve":"CVE-2023-48795"}}]}
                """);
        var o = scanner.scan(new ScanRequest(UUID.randomUUID(), ov.toString(), Map.of("format", "openvas")));
        assertTrue(o.findings().stream().anyMatch(d -> "OPENVAS_IMPORT".equals(d.getSubCategory())));
    }

    @Test
    void importsFaradaySonarDefectDojo() throws Exception {
        ImportScanner scanner = scanner(mock(ProwlerRunner.class), mock(KubeBenchRunner.class),
                mock(RuntimeIngestService.class));

        Path faraday = tmp.resolve("faraday.json");
        Files.writeString(faraday, """
                {"vulns":[{"value":{"_id":"1","name":"SQLi","severity":"high","target":"https://x/login",
                  "desc":"injection","type":"Vulnerability","owner":"faraday"}}]}
                """);
        var f = scanner.scan(new ScanRequest(UUID.randomUUID(), faraday.toString(), Map.of("format", "faraday")));
        assertTrue(f.findings().stream().anyMatch(d -> "FARADAY_IMPORT".equals(d.getSubCategory())));

        Path sonar = tmp.resolve("sonar.json");
        Files.writeString(sonar, """
                {"issues":[{"key":"k1","rule":"java:S3649","severity":"CRITICAL","component":"App.java",
                  "line":10,"message":"SQLi","type":"VULNERABILITY","effort":"30min"}]}
                """);
        var s = scanner.scan(new ScanRequest(UUID.randomUUID(), sonar.toString(), Map.of("format", "sonar")));
        assertTrue(s.findings().stream().anyMatch(d -> "SONAR_IMPORT".equals(d.getSubCategory())));

        Path dd = tmp.resolve("dd.json");
        Files.writeString(dd, """
                {"results":[{"id":9,"title":"XSS","severity":"High","file_path":"a.jsp","line":1,
                  "description":"xss","cwe":79,"active":true,"verified":true,"numerical_severity":"S1"}]}
                """);
        var d = scanner.scan(new ScanRequest(UUID.randomUUID(), dd.toString(), Map.of("format", "defectdojo")));
        assertTrue(d.findings().stream().anyMatch(x -> "DEFECTDOJO_IMPORT".equals(x.getSubCategory())));
    }

    @Test
    void importsNuclei() throws Exception {
        ImportScanner scanner = scanner(mock(ProwlerRunner.class), mock(KubeBenchRunner.class),
                mock(RuntimeIngestService.class));
        Path nuclei = tmp.resolve("nuclei.json");
        Files.writeString(nuclei, """
                [{"template-id":"cve-2021-44228","info":{"name":"Log4j","severity":"critical"},
                  "host":"https://x","matched-at":"https://x/","matcher-name":"header"}]
                """);
        var n = scanner.scan(new ScanRequest(UUID.randomUUID(), nuclei.toString(), Map.of("format", "nuclei")));
        assertTrue(n.findings().stream().anyMatch(x -> "NUCLEI_IMPORT".equals(x.getSubCategory())));
    }

    /** Real parse of samples/k8s/kube-hunter-sample.json (falls back to inline content if not found). */
    @Test
    void importsKubeHunterJsonFromSample() throws Exception {
        KubeHunterCatalogSyncService khCatalog = mock(KubeHunterCatalogSyncService.class);
        org.mockito.Mockito.when(khCatalog.lookup(org.mockito.ArgumentMatchers.anyString(),
                        org.mockito.ArgumentMatchers.any()))
                .thenReturn(Map.of("found", false));
        KubeHunterRunner realKubeHunter = new KubeHunterRunner(
                mock(ProcessRunner.class), new VulnScanProperties(), khCatalog);
        @SuppressWarnings("unchecked")
        ObjectProvider<ImportParserRegistry> parsers = mock(ObjectProvider.class);
        when(parsers.getIfAvailable()).thenReturn(null);
        ImportScanner scanner = new ImportScanner(
                mock(TrivyJsonParser.class),
                mock(GrypeRunner.class),
                mock(CheckovRunner.class),
                mock(ProwlerRunner.class),
                mock(KubeBenchRunner.class),
                realKubeHunter,
                mock(KubescapeCatalogSyncService.class),
                mock(RuntimeIngestService.class),
                parsers);
        Path f = tmp.resolve("kube-hunter.json");
        Files.writeString(f, kubeHunterSampleJson());
        var result = scanner.scan(new ScanRequest(UUID.randomUUID(), f.toString(), Map.of("format", "kube-hunter")));
        assertTrue(result.findings().stream().anyMatch(d -> "K8S_KUBE_HUNTER".equals(d.getSubCategory())));
        assertTrue(result.findings().stream().anyMatch(d -> d.getFingerprint() != null
                && d.getFingerprint().startsWith("kube-hunter|KHV005")));
    }

    private static String kubeHunterSampleJson() throws Exception {
        Path found = locateFromRepoRoot("samples/k8s/kube-hunter-sample.json");
        if (found != null) {
            return Files.readString(found);
        }
        return """
                {
                  "vulnerabilities": [
                    {"vid": "KHV005", "description": "Anonymous Authentication is allowed", "category": "Information Disclosure", "severity": "high"},
                    {"vid": "KHV002", "description": "K8s Version Disclosure", "category": "Information Disclosure", "severity": "low"}
                  ]
                }
                """;
    }

    private static Path locateFromRepoRoot(String relative) {
        Path dir = Path.of("").toAbsolutePath();
        for (int i = 0; i < 6 && dir != null; i++) {
            Path candidate = dir.resolve(relative);
            if (Files.exists(candidate)) {
                return candidate;
            }
            dir = dir.getParent();
        }
        return null;
    }

    private static ImportScanner scanner(ProwlerRunner prowler, KubeBenchRunner bench, RuntimeIngestService runtime) {
        @SuppressWarnings("unchecked")
        ObjectProvider<ImportParserRegistry> parsers = mock(ObjectProvider.class);
        when(parsers.getIfAvailable()).thenReturn(null);
        return new ImportScanner(
                mock(TrivyJsonParser.class),
                mock(GrypeRunner.class),
                mock(CheckovRunner.class),
                prowler,
                bench,
                mock(KubeHunterRunner.class),
                mock(KubescapeCatalogSyncService.class),
                runtime,
                parsers);
    }
}
