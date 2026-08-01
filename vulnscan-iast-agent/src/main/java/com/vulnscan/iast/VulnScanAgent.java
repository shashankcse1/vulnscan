package com.vulnscan.iast;

import java.lang.instrument.Instrumentation;

/**
 * IAST/RASP Java agent. Attach with:
 * {@code -javaagent:vulnscan-iast-agent.jar=apiUrl=http://localhost:8080,apiKey=...,appName=myapp}
 */
public final class VulnScanAgent {
    private VulnScanAgent() {}

    public static void premain(String args, Instrumentation inst) {
        agentmain(args, inst);
    }

    public static void agentmain(String args, Instrumentation inst) {
        AgentConfig cfg = AgentConfig.parse(args);
        EventReporter reporter = new EventReporter(cfg);
        RuntimeHook.install(reporter);
        inst.addTransformer(new SqlAndHttpTransformer(reporter), true);
        reporter.report("AGENT_START", "INFO", "VulnScan IAST agent started", "agent",
                "app=" + cfg.appName());
        Runtime.getRuntime().addShutdownHook(new Thread(reporter::flush));
    }
}
