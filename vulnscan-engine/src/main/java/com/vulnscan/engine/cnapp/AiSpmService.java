package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * AI-SPM (Wiz AI Security Posture Management style): inventory + findings heuristics for
 * LLM endpoints, model stores, vector DBs, and AI agent posture tags. Not a model scanner.
 */
@Service
public class AiSpmService {

    private static final Pattern AI_NAME = Pattern.compile(
            "(?i)(openai|anthropic|bedrock|sagemaker|vertex.?ai|azure.?openai|llm|gpt-|claude|"
                    + "mistral|ollama|langchain|vector|pinecone|weaviate|qdrant|chromadb|"
                    + "embedding|huggingface|ai-agent|copilot)");

    private final CloudAssetRepository assetRepository;
    private final FindingRepository findingRepository;

    public AiSpmService(CloudAssetRepository assetRepository,
                        FindingRepository findingRepository) {
        this.assetRepository = assetRepository;
        this.findingRepository = findingRepository;
    }

    public Map<String, Object> summary(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 100));
        List<CloudAssetEntity> assets = tenantId == null
                ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
        List<FindingEntity> findings = tenantId == null
                ? findingRepository.findTop200ByOrderByRiskScoreDesc()
                : findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId);

        int aiAssets = 0;
        int publicAi = 0;
        int unauthHint = 0;
        List<Map<String, Object>> assetsOut = new ArrayList<>();
        for (CloudAssetEntity a : assets) {
            if (!isAiAsset(a)) continue;
            aiAssets++;
            boolean pub = a.isPublicExposure();
            if (pub) publicAi++;
            String meta = a.getMetadataJson() == null ? "" : a.getMetadataJson().toLowerCase(Locale.ROOT);
            String tags = a.getTagsJson() == null ? "" : a.getTagsJson().toLowerCase(Locale.ROOT);
            boolean noAuth = meta.contains("\"auth\":\"none\"") || meta.contains("\"authentication\":\"none\"")
                    || tags.contains("unauthenticated") || tags.contains("\"auth\":\"none\"");
            if (noAuth) unauthHint++;
            boolean shellTools = tags.contains("shell") || tags.contains("\"tools\":\"*\"")
                    || meta.contains("unrestricted-tools");
            int risk = (pub ? 35 : 0) + (noAuth ? 40 : 0) + (shellTools ? 20 : 0)
                    + Math.min(15, a.getCriticality() * 3);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("assetId", a.getId().toString());
            row.put("name", a.getName());
            row.put("type", a.getAssetType());
            row.put("provider", a.getProvider());
            row.put("public", pub);
            row.put("unauthenticated", noAuth);
            row.put("unrestrictedTools", shellTools);
            row.put("riskScore", Math.min(100, risk));
            row.put("severity", risk >= 70 ? "CRITICAL" : risk >= 45 ? "HIGH" : "MEDIUM");
            row.put("issue", noAuth ? "AI endpoint without auth" : pub ? "Public AI surface" : "AI asset");
            assetsOut.add(row);
        }
        assetsOut.sort((x, y) -> Integer.compare(
                ((Number) y.get("riskScore")).intValue(),
                ((Number) x.get("riskScore")).intValue()));
        if (assetsOut.size() > cap) assetsOut = new ArrayList<>(assetsOut.subList(0, cap));

        List<Map<String, Object>> findingHits = new ArrayList<>();
        int aiFindings = 0;
        for (FindingEntity f : findings) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            if (!isAiFinding(f)) continue;
            aiFindings++;
            if (findingHits.size() >= cap) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("findingId", f.getId().toString());
            row.put("title", f.getTitle());
            row.put("severity", f.getSeverity() == null ? "UNKNOWN" : f.getSeverity().name());
            row.put("category", f.getCategory() == null ? null : f.getCategory().name());
            row.put("subCategory", f.getSubCategory());
            row.put("riskScore", f.getRiskScore());
            findingHits.add(row);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("aiAssets", aiAssets);
        out.put("publicAi", publicAi);
        out.put("unauthenticatedHints", unauthHint);
        out.put("aiFindings", aiFindings);
        out.put("assets", assetsOut);
        out.put("findings", findingHits);
        out.put("count", assetsOut.size());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "AI-SPM heuristics over inventory names/tags + AI-agent findings (not model red-teaming)");
        return out;
    }

    private static boolean isAiAsset(CloudAssetEntity a) {
        String type = a.getAssetType() == null ? "" : a.getAssetType();
        String name = a.getName() == null ? "" : a.getName();
        String tags = a.getTagsJson() == null ? "" : a.getTagsJson();
        String meta = a.getMetadataJson() == null ? "" : a.getMetadataJson();
        String blob = type + " " + name + " " + tags + " " + meta;
        return AI_NAME.matcher(blob).find()
                || type.toLowerCase(Locale.ROOT).contains("sagemaker")
                || type.toLowerCase(Locale.ROOT).contains("bedrock")
                || type.toLowerCase(Locale.ROOT).contains("ai-endpoint");
    }

    private static boolean isAiFinding(FindingEntity f) {
        String sub = f.getSubCategory() == null ? "" : f.getSubCategory().toLowerCase(Locale.ROOT);
        String title = f.getTitle() == null ? "" : f.getTitle().toLowerCase(Locale.ROOT);
        String tags = f.getComplianceTags() == null ? "" : f.getComplianceTags().toLowerCase(Locale.ROOT);
        if (sub.contains("ai_agent") || sub.contains("ai-spm") || tags.contains("ai-spm")) return true;
        if (f.getCategory() == FindingCategory.AGENT_GAP
                && (title.contains("ai") || title.contains("llm") || sub.contains("agent"))) return true;
        return AI_NAME.matcher(title + " " + sub).find();
    }
}
