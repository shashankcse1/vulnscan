package com.vulnscan.engine.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.ArrayList;
import java.util.List;

@ConfigurationProperties(prefix = "vulnscan")
public class VulnScanProperties {

    private boolean preferExternal = true;
    private boolean allowBuiltinFallback = true;
    private boolean airGap = false;
    private Tools tools = new Tools();
    private Builtin builtin = new Builtin();
    private Scan scan = new Scan();
    private Webhook webhook = new Webhook();
    private Auth auth = new Auth();
    private Agents agents = new Agents();
    private Ticket ticket = new Ticket();
    /** Wave 23 — ASM snapshot warehouse retention. */
    private Asm asm = new Asm();
    /** Wave 33 — enterprise data retention. */
    private Retention retention = new Retention();
    /** Wave 33 — suppression dual-control. */
    private Suppressions suppressions = new Suppressions();
    /** Wave 35 — optional Neo4j Cypher graph. */
    private Graph graph = new Graph();
    /**
     * Optional list of enricher hints (e.g. {@code spotbugs}) that operators expect to run.
     * Purely advisory — {@code CodeScanner} surfaces an INFO finding when an enricher is
     * configured here (or via scan {@code options.enrichers}) but its tool isn't available.
     */
    private List<String> enrichers = new ArrayList<>();

    public boolean isPreferExternal() {
        return preferExternal;
    }

    public void setPreferExternal(boolean preferExternal) {
        this.preferExternal = preferExternal;
    }

    public boolean isAllowBuiltinFallback() {
        return allowBuiltinFallback;
    }

    public void setAllowBuiltinFallback(boolean allowBuiltinFallback) {
        this.allowBuiltinFallback = allowBuiltinFallback;
    }

    public boolean isAirGap() {
        return airGap;
    }

    public void setAirGap(boolean airGap) {
        this.airGap = airGap;
    }

    public Tools getTools() {
        return tools;
    }

    public void setTools(Tools tools) {
        this.tools = tools;
    }

    public Builtin getBuiltin() {
        return builtin;
    }

    public void setBuiltin(Builtin builtin) {
        this.builtin = builtin;
    }

    public Scan getScan() {
        return scan;
    }

    public void setScan(Scan scan) {
        this.scan = scan;
    }

    public Webhook getWebhook() {
        return webhook;
    }

    public void setWebhook(Webhook webhook) {
        this.webhook = webhook;
    }

    public Auth getAuth() {
        return auth;
    }

    public void setAuth(Auth auth) {
        this.auth = auth;
    }

    public Agents getAgents() {
        return agents;
    }

    public void setAgents(Agents agents) {
        this.agents = agents;
    }

    public Ticket getTicket() {
        return ticket;
    }

    public void setTicket(Ticket ticket) {
        this.ticket = ticket == null ? new Ticket() : ticket;
    }

    public Asm getAsm() {
        return asm;
    }

    public void setAsm(Asm asm) {
        this.asm = asm == null ? new Asm() : asm;
    }

    public Retention getRetention() {
        return retention;
    }

    public void setRetention(Retention retention) {
        this.retention = retention == null ? new Retention() : retention;
    }

    public Suppressions getSuppressions() {
        return suppressions;
    }

    public void setSuppressions(Suppressions suppressions) {
        this.suppressions = suppressions == null ? new Suppressions() : suppressions;
    }

    public Graph getGraph() {
        return graph;
    }

    public void setGraph(Graph graph) {
        this.graph = graph == null ? new Graph() : graph;
    }

    public List<String> getEnrichers() {
        return enrichers;
    }

    public void setEnrichers(List<String> enrichers) {
        this.enrichers = enrichers == null ? new ArrayList<>() : enrichers;
    }

    public static class Webhook {
        private String url = "";
        /** generic | slack */
        private String format = "generic";
        /** Wave 33 — HMAC-SHA256 secret for {@code X-VulnScan-Signature}. */
        private String secret = "";
        /** Wave 33 — delivery attempts (1 = no retry). */
        private int maxRetries = 3;
        private long retryBackoffMs = 500;

        public String getUrl() {
            return url;
        }

        public void setUrl(String url) {
            this.url = url;
        }

        public String getFormat() {
            return format;
        }

        public void setFormat(String format) {
            this.format = format;
        }

        public String getSecret() {
            return secret;
        }

        public void setSecret(String secret) {
            this.secret = secret == null ? "" : secret;
        }

        public int getMaxRetries() {
            return maxRetries;
        }

        public void setMaxRetries(int maxRetries) {
            this.maxRetries = Math.max(1, maxRetries);
        }

        public long getRetryBackoffMs() {
            return retryBackoffMs;
        }

        public void setRetryBackoffMs(long retryBackoffMs) {
            this.retryBackoffMs = Math.max(0, retryBackoffMs);
        }
    }

    /** Wave 33 — data retention / purge. */
    public static class Retention {
        /** 0 = disabled. */
        private int findingsDays = 0;
        private int auditDays = 0;
        private int completedScansDays = 0;

        public int getFindingsDays() { return findingsDays; }
        public void setFindingsDays(int findingsDays) { this.findingsDays = Math.max(0, findingsDays); }
        public int getAuditDays() { return auditDays; }
        public void setAuditDays(int auditDays) { this.auditDays = Math.max(0, auditDays); }
        public int getCompletedScansDays() { return completedScansDays; }
        public void setCompletedScansDays(int completedScansDays) {
            this.completedScansDays = Math.max(0, completedScansDays);
        }
    }

    /** Wave 33 — maker-checker for risk acceptance. */
    public static class Suppressions {
        private boolean requireApproval = false;

        public boolean isRequireApproval() { return requireApproval; }
        public void setRequireApproval(boolean requireApproval) { this.requireApproval = requireApproval; }
    }

    /** Wave 35 — Neo4j optional Cypher backend. */
    public static class Graph {
        private Neo4j neo4j = new Neo4j();

        public Neo4j getNeo4j() { return neo4j; }
        public void setNeo4j(Neo4j neo4j) { this.neo4j = neo4j == null ? new Neo4j() : neo4j; }

        public static class Neo4j {
            private boolean enabled = false;
            private String uri = "bolt://localhost:7687";
            private String username = "neo4j";
            private String password = "";
            private boolean syncOnEnrich = true;

            public boolean isEnabled() { return enabled; }
            public void setEnabled(boolean enabled) { this.enabled = enabled; }
            public String getUri() { return uri; }
            public void setUri(String uri) { this.uri = uri == null ? "" : uri; }
            public String getUsername() { return username; }
            public void setUsername(String username) { this.username = username == null ? "" : username; }
            public String getPassword() { return password; }
            public void setPassword(String password) { this.password = password == null ? "" : password; }
            public boolean isSyncOnEnrich() { return syncOnEnrich; }
            public void setSyncOnEnrich(boolean syncOnEnrich) { this.syncOnEnrich = syncOnEnrich; }
        }
    }

    /** Wave 17 — inbound ticket webhook (Jira/ServiceNow status mirror). */
    public static class Ticket {
        /** Shared secret for {@code X-VulnScan-Webhook-Secret}; blank = open in VPC (API still preferred). */
        private String webhookSecret = "";

        public String getWebhookSecret() {
            return webhookSecret;
        }

        public void setWebhookSecret(String webhookSecret) {
            this.webhookSecret = webhookSecret == null ? "" : webhookSecret;
        }
    }

    /** Wave 23 — ASM exposure snapshot warehouse. */
    public static class Asm {
        /** Days to keep snapshot rows; Continuous Detect prune uses this (default 365). */
        private int retentionDays = 365;

        public int getRetentionDays() {
            return retentionDays;
        }

        public void setRetentionDays(int retentionDays) {
            this.retentionDays = retentionDays;
        }
    }

    public static class Auth {
        private String oidcIssuer = "";
        /** JWKS URL; when blank and issuer set, defaults to Keycloak `{issuer}/protocol/openid-connect/certs`. */
        private String oidcJwks = "";
        /** Optional expected JWT audience (e.g. client id). */
        private String oidcAudience = "";
        /** Wave 21 — OIDC auth-code client id (public or confidential). */
        private String oidcClientId = "";
        /** Optional client secret for confidential clients. */
        private String oidcClientSecret = "";
        /** Browser callback; default local ACS-style redirect. */
        private String oidcRedirectUri = "http://localhost:8080/api/v1/auth/oidc/callback";
        private String oidcScopes = "openid email profile";
        private String samlEntityId = "urn:vulnscan:sp";
        private String samlAcs = "http://localhost:8080/api/v1/auth/saml/acs";
        private String samlCertPem = "";
        private boolean samlAllowUnsigned = false;

        public String getOidcIssuer() { return oidcIssuer; }
        public void setOidcIssuer(String oidcIssuer) { this.oidcIssuer = oidcIssuer; }
        public String getOidcJwks() { return oidcJwks; }
        public void setOidcJwks(String oidcJwks) { this.oidcJwks = oidcJwks; }
        public String getOidcAudience() { return oidcAudience; }
        public void setOidcAudience(String oidcAudience) { this.oidcAudience = oidcAudience; }
        public String getOidcClientId() { return oidcClientId; }
        public void setOidcClientId(String oidcClientId) { this.oidcClientId = oidcClientId; }
        public String getOidcClientSecret() { return oidcClientSecret; }
        public void setOidcClientSecret(String oidcClientSecret) { this.oidcClientSecret = oidcClientSecret; }
        public String getOidcRedirectUri() { return oidcRedirectUri; }
        public void setOidcRedirectUri(String oidcRedirectUri) { this.oidcRedirectUri = oidcRedirectUri; }
        public String getOidcScopes() { return oidcScopes; }
        public void setOidcScopes(String oidcScopes) { this.oidcScopes = oidcScopes; }
        public String getSamlEntityId() { return samlEntityId; }
        public void setSamlEntityId(String samlEntityId) { this.samlEntityId = samlEntityId; }
        public String getSamlAcs() { return samlAcs; }
        public void setSamlAcs(String samlAcs) { this.samlAcs = samlAcs; }
        public String getSamlCertPem() { return samlCertPem; }
        public void setSamlCertPem(String samlCertPem) { this.samlCertPem = samlCertPem; }
        public boolean isSamlAllowUnsigned() { return samlAllowUnsigned; }
        public void setSamlAllowUnsigned(boolean samlAllowUnsigned) { this.samlAllowUnsigned = samlAllowUnsigned; }
    }

    public static class Tools {
        private String trivyPath = "trivy";
        private String gitleaksPath = "gitleaks";
        private String semgrepPath = "semgrep";
        private String osvScannerPath = "osv-scanner";
        private String zapPath = "zap.sh";
        private String cosignPath = "cosign";
        private String nucleiPath = "nuclei";
        private String nmapPath = "nmap";
        private String trufflehogPath = "trufflehog";
        private String spotbugsPath = "spotbugs";
        private String codeqlPath = "codeql";
        private String codeqlQuerySuite = "codeql/java-queries:codeql-suites/java-security-extended.qls";
        private String checkovPath = "checkov";
        private String kubeBenchPath = "kube-bench";
        private String grypePath = "grype";
        private String syftPath = "syft";
        private String prowlerPath = "prowler";
        private String kubeHunterPath = "kube-hunter";

        public String getTrivyPath() {
            return trivyPath;
        }

        public void setTrivyPath(String trivyPath) {
            this.trivyPath = trivyPath;
        }

        public String getGitleaksPath() {
            return gitleaksPath;
        }

        public void setGitleaksPath(String gitleaksPath) {
            this.gitleaksPath = gitleaksPath;
        }

        public String getSemgrepPath() {
            return semgrepPath;
        }

        public void setSemgrepPath(String semgrepPath) {
            this.semgrepPath = semgrepPath;
        }

        public String getOsvScannerPath() {
            return osvScannerPath;
        }

        public void setOsvScannerPath(String osvScannerPath) {
            this.osvScannerPath = osvScannerPath;
        }

        public String getZapPath() {
            return zapPath;
        }

        public void setZapPath(String zapPath) {
            this.zapPath = zapPath;
        }

        public String getCosignPath() {
            return cosignPath;
        }

        public void setCosignPath(String cosignPath) {
            this.cosignPath = cosignPath;
        }

        public String getNucleiPath() {
            return nucleiPath;
        }

        public void setNucleiPath(String nucleiPath) {
            this.nucleiPath = nucleiPath;
        }

        public String getNmapPath() {
            return nmapPath;
        }

        public void setNmapPath(String nmapPath) {
            this.nmapPath = nmapPath;
        }

        public String getTrufflehogPath() {
            return trufflehogPath;
        }

        public void setTrufflehogPath(String trufflehogPath) {
            this.trufflehogPath = trufflehogPath;
        }

        public String getSpotbugsPath() {
            return spotbugsPath;
        }

        public void setSpotbugsPath(String spotbugsPath) {
            this.spotbugsPath = spotbugsPath;
        }

        public String getCodeqlPath() {
            return codeqlPath;
        }

        public void setCodeqlPath(String codeqlPath) {
            this.codeqlPath = codeqlPath;
        }

        public String getCodeqlQuerySuite() {
            return codeqlQuerySuite;
        }

        public void setCodeqlQuerySuite(String codeqlQuerySuite) {
            this.codeqlQuerySuite = codeqlQuerySuite;
        }

        public String getCheckovPath() { return checkovPath; }
        public void setCheckovPath(String checkovPath) { this.checkovPath = checkovPath; }
        public String getKubeBenchPath() { return kubeBenchPath; }
        public void setKubeBenchPath(String kubeBenchPath) { this.kubeBenchPath = kubeBenchPath; }
        public String getGrypePath() { return grypePath; }
        public void setGrypePath(String grypePath) { this.grypePath = grypePath; }
        public String getSyftPath() { return syftPath; }
        public void setSyftPath(String syftPath) { this.syftPath = syftPath; }
        public String getProwlerPath() { return prowlerPath; }
        public void setProwlerPath(String prowlerPath) { this.prowlerPath = prowlerPath; }
        public String getKubeHunterPath() { return kubeHunterPath; }
        public void setKubeHunterPath(String kubeHunterPath) { this.kubeHunterPath = kubeHunterPath; }
    }

    public static class Builtin {
        private String secretsRulesDir = "rules/secrets";
        private String sastRulesDir = "rules/sast";
        private String iacRulesDir = "rules/iac";
        private String licensePolicy = "policies/licenses.yaml";
        private boolean malwareHeuristics = true;

        public String getSecretsRulesDir() {
            return secretsRulesDir;
        }

        public void setSecretsRulesDir(String secretsRulesDir) {
            this.secretsRulesDir = secretsRulesDir;
        }

        public String getSastRulesDir() {
            return sastRulesDir;
        }

        public void setSastRulesDir(String sastRulesDir) {
            this.sastRulesDir = sastRulesDir;
        }

        public String getIacRulesDir() {
            return iacRulesDir;
        }

        public void setIacRulesDir(String iacRulesDir) {
            this.iacRulesDir = iacRulesDir;
        }

        public String getLicensePolicy() {
            return licensePolicy;
        }

        public void setLicensePolicy(String licensePolicy) {
            this.licensePolicy = licensePolicy;
        }

        public boolean isMalwareHeuristics() {
            return malwareHeuristics;
        }

        public void setMalwareHeuristics(boolean malwareHeuristics) {
            this.malwareHeuristics = malwareHeuristics;
        }
    }

    /** Agent coverage policy pack settings (see {@code policies/agents}). */
    public static class Agents {
        private String policyDir = "policies/agents";
        private String defaultPack = "production-baseline";

        public String getPolicyDir() {
            return policyDir;
        }

        public void setPolicyDir(String policyDir) {
            this.policyDir = policyDir;
        }

        public String getDefaultPack() {
            return defaultPack;
        }

        public void setDefaultPack(String defaultPack) {
            this.defaultPack = defaultPack;
        }
    }

    public static class Scan {
        private int maxConcurrent = 4;
        private String defaultTimeout = "15m";

        public int getMaxConcurrent() {
            return maxConcurrent;
        }

        public void setMaxConcurrent(int maxConcurrent) {
            this.maxConcurrent = maxConcurrent;
        }

        public String getDefaultTimeout() {
            return defaultTimeout;
        }

        public void setDefaultTimeout(String defaultTimeout) {
            this.defaultTimeout = defaultTimeout;
        }
    }
}
