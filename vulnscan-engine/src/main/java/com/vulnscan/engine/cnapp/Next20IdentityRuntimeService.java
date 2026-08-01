package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.EdrAgentEntity;
import com.vulnscan.core.entity.EdrAlertEntity;
import com.vulnscan.core.entity.EdrIocEntity;
import com.vulnscan.core.entity.EdrSyncedAssetEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrAgentRepository;
import com.vulnscan.core.repository.EdrAlertRepository;
import com.vulnscan.core.repository.EdrIocRepository;
import com.vulnscan.core.repository.EdrSyncedAssetRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 25 Next-20 Pack — identity/runtime cues (6–10).
 */
@Service
public class Next20IdentityRuntimeService {

    private final CloudAssetRepository assetRepository;
    private final EdrAgentRepository agentRepository;
    private final EdrAlertRepository alertRepository;
    private final EdrIocRepository iocRepository;
    private final EdrSyncedAssetRepository syncedAssetRepository;

    public Next20IdentityRuntimeService(CloudAssetRepository assetRepository,
                                        EdrAgentRepository agentRepository,
                                        EdrAlertRepository alertRepository,
                                        EdrIocRepository iocRepository,
                                        EdrSyncedAssetRepository syncedAssetRepository) {
        this.assetRepository = assetRepository;
        this.agentRepository = agentRepository;
        this.alertRepository = alertRepository;
        this.iocRepository = iocRepository;
        this.syncedAssetRepository = syncedAssetRepository;
    }

    /** 6) Root / break-glass account usage cues. */
    public Map<String, Object> rootAccountUsageCues(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.typeHas(a, "user", "iam", "account", "identity", "login")) continue;
            if (!FortyPackSupport.metaHas(a, "root", "accountroot", "consolelogin", "lastusedroot",
                    "rootuser", "breakglass")) continue;
            if (items.size() >= cap) break;
            items.add(TwentyPackSupport.row("CRITICAL", "root/break-glass account activity cue",
                    FortyPackSupport.baseAsset(a)));
        }
        for (EdrAlertEntity al : alertRepository.findTop100ByOrderByCreatedAtDesc()) {
            if (items.size() >= cap) break;
            String blob = ((al.getTitle() == null ? "" : al.getTitle()) + " "
                    + (al.getDescription() == null ? "" : al.getDescription())).toLowerCase(Locale.ROOT);
            if (!(blob.contains("root") || blob.contains("break glass") || blob.contains("break-glass"))) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("alertId", al.getId().toString());
            row.put("title", al.getTitle());
            row.put("hostname", al.getHostname());
            row.put("severity", "CRITICAL");
            row.put("reason", "EDR alert mentioning root/break-glass");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Root/break-glass usage cues from identity inventory + EDR alerts");
    }

    /** 7) Dormant admin roles (admin + unused/stale metadata). */
    public Map<String, Object> dormantAdminRoles(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.typeHas(a, "role", "iam", "group", "policy")) continue;
            boolean admin = FortyPackSupport.metaHas(a, "administrator", "adminaccess", "poweruser",
                    "\"action\":\"*\"", "arn:aws:iam::aws:policy/administrator");
            boolean dormant = FortyPackSupport.metaHas(a, "unused", "lastused\":null", "accessadvisor",
                    "notused", "stale", "90days", "never");
            if (!admin) continue;
            if (!dormant && !FortyPackSupport.metaHas(a, "lastused")) {
                // admin without last-used evidence
                dormant = true;
            }
            if (!dormant) continue;
            if (items.size() >= cap) break;
            items.add(TwentyPackSupport.row("HIGH", "admin-capable role lacking recent-use evidence",
                    FortyPackSupport.baseAsset(a)));
        }
        return TwentyPackSupport.out(items, tenantId,
                "Admin IAM roles with unused/stale cues — Access Advisor metadata, not live IdP");
    }

    /** 8) Falco shell / interactive exec cues. */
    public Map<String, Object> falcoShellSpawn(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (EdrSyncedAssetEntity a : syncedAssetRepository.findByKindOrderByNameAsc("falco")) {
            String name = a.getName() == null ? "" : a.getName().toLowerCase(Locale.ROOT);
            String meta = a.getMetadataJson() == null ? "" : a.getMetadataJson().toLowerCase(Locale.ROOT);
            String blob = name + " " + meta;
            if (!(blob.contains("shell") || blob.contains("bash") || blob.contains("execve")
                    || blob.contains("terminal") || blob.contains("kubectl exec") || blob.contains("spawn"))) {
                continue;
            }
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("name", a.getName());
            row.put("externalId", a.getExternalId());
            row.put("status", a.getStatus());
            row.put("severity", "HIGH");
            row.put("reason", "Falco runtime event with shell/exec cue");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Falco ingested shell/exec events — open-source runtime cue, not Falco SaaS");
    }

    /** 9) EDR agents in reduced functionality mode. */
    public Map<String, Object> edrReducedFunctionality(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (EdrAgentEntity ag : agentRepository.findAll()) {
            if (!ag.isReducedFunctionality()
                    && !(ag.getMetadataJson() != null
                    && ag.getMetadataJson().toLowerCase(Locale.ROOT).contains("reduced"))) {
                continue;
            }
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("hostname", ag.getHostname());
            row.put("provider", ag.getProvider());
            row.put("status", ag.getStatus());
            row.put("platform", ag.getPlatform());
            row.put("severity", "HIGH");
            row.put("reason", "EDR agent reduced functionality / sensor degraded");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "EDR agents reporting reduced functionality — sync cue, not Falcon console");
    }

    /** 10) IOC indicators without contained hosts. */
    public Map<String, Object> iocUncontainedHosts(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        Map<String, EdrAgentEntity> agents = new LinkedHashMap<>();
        for (EdrAgentEntity ag : agentRepository.findAll()) {
            if (ag.getHostname() != null) {
                agents.put(ag.getHostname().toLowerCase(Locale.ROOT), ag);
            }
        }
        List<Map<String, Object>> items = new ArrayList<>();
        for (EdrIocEntity ioc : iocRepository.findTop200ByOrderByCreatedAtDesc()) {
            String sev = ioc.getSeverity() == null ? "" : ioc.getSeverity().toUpperCase(Locale.ROOT);
            if (!(sev.contains("HIGH") || sev.contains("CRITICAL"))) continue;
            // Pair with alerts mentioning the IOC value
            for (EdrAlertEntity al : alertRepository.findTop100ByOrderByCreatedAtDesc()) {
                String blob = ((al.getTitle() == null ? "" : al.getTitle()) + " "
                        + (al.getDescription() == null ? "" : al.getDescription()) + " "
                        + (al.getHostname() == null ? "" : al.getHostname())).toLowerCase(Locale.ROOT);
                String val = ioc.getValue() == null ? "" : ioc.getValue().toLowerCase(Locale.ROOT);
                if (val.isBlank() || !blob.contains(val)) continue;
                EdrAgentEntity ag = agents.get(al.getHostname() == null ? "" : al.getHostname().toLowerCase(Locale.ROOT));
                if (ag != null && ag.isContained()) continue;
                if (items.size() >= cap) break;
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("iocValue", ioc.getValue());
                row.put("iocType", ioc.getIocType());
                row.put("hostname", al.getHostname());
                row.put("alertTitle", al.getTitle());
                row.put("contained", ag != null && ag.isContained());
                row.put("severity", sev.isBlank() ? "HIGH" : sev);
                row.put("reason", "IOC-linked alert on host not contained");
                items.add(row);
            }
            if (items.size() >= cap) break;
        }
        return TwentyPackSupport.out(items, tenantId,
                "HIGH/CRITICAL IOCs joined to alerts on non-contained hosts — EDR control-plane cue");
    }

    private List<CloudAssetEntity> assets(UUID tenantId) {
        return tenantId == null ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
    }
}
