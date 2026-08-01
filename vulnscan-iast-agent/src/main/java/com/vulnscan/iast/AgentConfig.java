package com.vulnscan.iast;

import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

/**
 * Agent args: {@code apiUrl=...,apiKey=...,appName=...,raspBlock=true}
 */
public record AgentConfig(String apiUrl, String apiKey, String appName, String agentId, boolean raspBlock) {
    static AgentConfig parse(String args) {
        Map<String, String> m = new HashMap<>();
        if (args != null) {
            for (String part : args.split(",")) {
                String[] kv = part.split("=", 2);
                if (kv.length == 2) m.put(kv[0].trim(), kv[1].trim());
            }
        }
        String api = m.getOrDefault("apiUrl", System.getenv().getOrDefault("VULNSCAN_API_URL", "http://localhost:8080"));
        String key = m.getOrDefault("apiKey", System.getenv().getOrDefault("VULNSCAN_API_KEY", ""));
        String app = m.getOrDefault("appName", System.getenv().getOrDefault("VULNSCAN_APP_NAME", "unknown"));
        boolean block = Boolean.parseBoolean(m.getOrDefault("raspBlock",
                System.getenv().getOrDefault("VULNSCAN_RASP_BLOCK", "false")));
        return new AgentConfig(api, key, app, UUID.randomUUID().toString().substring(0, 8), block);
    }
}
