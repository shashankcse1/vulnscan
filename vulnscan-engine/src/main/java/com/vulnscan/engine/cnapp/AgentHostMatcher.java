package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.EdrAgentEntity;

import java.util.Collection;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Shared hostname / instance-id matching between cloud inventory and EDR agents (Falcon cue).
 */
public final class AgentHostMatcher {

    private AgentHostMatcher() {}

    public static Set<String> agentKeys(Collection<EdrAgentEntity> agents) {
        Set<String> keys = new HashSet<>();
        for (EdrAgentEntity a : agents) {
            addKey(keys, a.getHostname());
            addKey(keys, a.getExternalId());
            addKey(keys, a.getCloudInstanceId());
        }
        return keys;
    }

    public static boolean covered(CloudAssetEntity asset, Set<String> agentKeys) {
        if (asset == null || agentKeys == null || agentKeys.isEmpty()) return false;
        for (String candidate : assetKeys(asset)) {
            if (agentKeys.contains(candidate)) return true;
            for (String ak : agentKeys) {
                if (ak.length() > 2 && (candidate.contains(ak) || ak.contains(candidate))) return true;
            }
        }
        return false;
    }

    public static boolean isCompute(String type) {
        if (type == null) return false;
        String t = type.toLowerCase(Locale.ROOT);
        return t.contains("ec2") || t.equals("vm") || t.equals("gce") || t.contains("instance")
                || t.contains("aks-node") || t.contains("eks-node") || t.contains("compute")
                || t.equals("lambda") || t.contains("function");
    }

    static Set<String> assetKeys(CloudAssetEntity a) {
        Set<String> keys = new HashSet<>();
        addKey(keys, a.getName());
        addKey(keys, a.getExternalId());
        String meta = a.getMetadataJson() == null ? "" : a.getMetadataJson();
        for (String key : new String[]{"PrivateDnsName", "computerDnsName", "hostname", "InstanceId", "vmId"}) {
            int i = meta.indexOf("\"" + key + "\"");
            if (i < 0) continue;
            int colon = meta.indexOf(':', i);
            int q1 = meta.indexOf('"', colon + 1);
            int q2 = meta.indexOf('"', q1 + 1);
            if (q1 >= 0 && q2 > q1) addKey(keys, meta.substring(q1 + 1, q2));
        }
        return keys;
    }

    private static void addKey(Set<String> keys, String raw) {
        if (raw == null || raw.isBlank()) return;
        String k = raw.trim().toLowerCase(Locale.ROOT);
        keys.add(k);
        int dot = k.indexOf('.');
        if (dot > 1) keys.add(k.substring(0, dot));
    }
}
