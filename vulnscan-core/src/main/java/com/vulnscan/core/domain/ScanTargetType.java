package com.vulnscan.core.domain;

public enum ScanTargetType {
    WEB_APP,
    API,
    KUBERNETES,
    CONTAINER,
    REGISTRY,
    CODE,
    IAC,
    REPOSITORY,
    SECRETS,
    LICENSE,
    NETWORK,
    SBOM,
    PROVENANCE,
    AGENT_GAP,
    ZERO_TRUST,
    /** Live cloud account / cloud IaC Zero Trust posture (AWS first; Azure/GCP IaC patterns). */
    CLOUD_ZT,
    /** Multi-cloud asset inventory (AWS / Azure / GCP account graph). */
    CLOUD_INVENTORY,
    /** Cloud identity / CIEM posture (IAM roles, wildcards, Access Analyzer). */
    CIEM,
    /** Agentless cloud findings (Inspector / Defender for Cloud / SCC). */
    AGENTLESS,
    /** Phase B image agentless: registry digests → workload bind → SBOM/CVE join. */
    IMAGE_AGENTLESS,
    /** Phase C snapshot agentless: volume/disk/snapshot inventory → optional fs CVE scan. */
    SNAPSHOT_AGENTLESS,
    /** Data security posture (DSPM-lite) over cloud data stores. */
    DSPM,
    /** Firmware / filesystem image analysis. */
    FIRMWARE,
    /** Mobile APK / IPA package analysis. */
    MOBILE,
    /** IAST/RASP runtime telemetry ingest target (agent events file or stream dump). */
    IAST,
    IMPORT
}
