package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.external.AirGapCatalogApplianceService;
import com.vulnscan.engine.external.AirGapDarkSiteService;
import com.vulnscan.engine.external.AirGapSignedBundleService;
import com.vulnscan.engine.external.AirGapTrustRootService;
import com.vulnscan.engine.external.AirGapWarehouseService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/** Waves 186–189 — signed air-gap bundles, freshness SLA, dark-site readiness, bundle warehouse. */
@RestController
@RequestMapping("/api/v1/integrations/airgap")
public class AirGapSignedBundleController {

    private final AirGapSignedBundleService signedBundles;
    private final AirGapCatalogApplianceService appliance;
    private final AirGapDarkSiteService darkSite;
    private final AirGapWarehouseService warehouse;
    private final AirGapTrustRootService trustRoots;

    public AirGapSignedBundleController(AirGapSignedBundleService signedBundles,
                                        AirGapCatalogApplianceService appliance,
                                        AirGapDarkSiteService darkSite,
                                        AirGapWarehouseService warehouse,
                                        AirGapTrustRootService trustRoots) {
        this.signedBundles = signedBundles;
        this.appliance = appliance;
        this.darkSite = darkSite;
        this.warehouse = warehouse;
        this.trustRoots = trustRoots;
    }

    /** Wave 186 — export the catalog manifest with an Ed25519 signature over its canonical hash. */
    @PostMapping("/bundle/export-signed")
    public Map<String, Object> exportSigned() {
        AuthContext.requireAtLeast(Role.ANALYST);
        return signedBundles.exportSigned(AuthContext.tenantId(), AuthContext.subject());
    }

    /** Wave 186 — verify a signed bundle and apply it; 400 when the signature does not verify. */
    @PostMapping("/bundle/import-signed")
    public Map<String, Object> importSigned(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return signedBundles.importSigned(body, AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/bundle/signed")
    public Map<String, Object> signedBundles(@RequestParam(defaultValue = "20") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return signedBundles.recentBundles(AuthContext.tenantId(), limit);
    }

    /** Wave 187 — per-domain freshness SLA. */
    @GetMapping("/freshness")
    public Map<String, Object> freshness() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return appliance.freshness(AuthContext.tenantId());
    }

    /** Wave 188 — dark-site readiness plan built from live probes. */
    @GetMapping("/dark-site/plan")
    public Map<String, Object> darkSitePlan() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return darkSite.plan(AuthContext.tenantId());
    }

    /** Wave 188 — execute each dark-site readiness check. */
    @PostMapping("/dark-site/validate")
    public Map<String, Object> darkSiteValidate(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return darkSite.validate(body == null ? Map.of() : body, AuthContext.tenantId());
    }

    /** Wave 189 — write a freshly signed bundle to the local warehouse and make it active. */
    @PostMapping("/warehouse/store")
    public Map<String, Object> warehouseStore() {
        AuthContext.requireAtLeast(Role.ANALYST);
        return warehouse.store(AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/warehouse/list")
    public Map<String, Object> warehouseList(@RequestParam(defaultValue = "20") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return warehouse.list(AuthContext.tenantId(), limit);
    }

    @GetMapping("/warehouse/diff")
    public Map<String, Object> warehouseDiff() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return warehouse.diff(AuthContext.tenantId());
    }

    /** Wave 189 — re-import the previously active bundle (dry-run unless {@code dryRun:false}). */
    @PostMapping("/warehouse/rollback")
    public Map<String, Object> warehouseRollback(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return warehouse.rollback(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    /** Wave 210 — list durable staging trust roots. */
    @GetMapping("/trust-roots")
    public Map<String, Object> trustRoots(@RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return trustRoots.list(AuthContext.tenantId(), limit);
    }

    @GetMapping("/trust-roots/summary")
    public Map<String, Object> trustRootsSummary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return trustRoots.summary(AuthContext.tenantId());
    }

    @PostMapping("/trust-roots")
    public Map<String, Object> registerTrustRoot(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return trustRoots.register(body, AuthContext.tenantId(), AuthContext.subject());
    }

    /** Pin the current session signing key into the trust-root allowlist. */
    @PostMapping("/trust-roots/pin-session")
    public Map<String, Object> pinSessionTrustRoot() {
        AuthContext.requireAtLeast(Role.ANALYST);
        return trustRoots.pinSession(AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/transfer-receipts")
    public Map<String, Object> transferReceipts(@RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return trustRoots.receipts(AuthContext.tenantId(), limit);
    }

    /** Export-signed → pin trust root → warehouse store → persist transfer receipt. */
    @PostMapping("/transfer-receipts")
    public Map<String, Object> recordTransfer(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return trustRoots.recordTransfer(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }
}
