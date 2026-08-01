package com.vulnscan.engine.external;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.config.VulnScanProperties;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Optional nmap enricher. Reports open ports from real nmap output — never invents CVEs.
 */
@Component
public class NmapRunner {

    private static final Pattern PORT_LINE = Pattern.compile(
            "(?m)^(\\d+)/(tcp|udp)\\s+open\\s+(\\S+)");

    private final ProcessRunner processRunner;
    private final VulnScanProperties properties;

    public NmapRunner(ProcessRunner processRunner, VulnScanProperties properties) {
        this.processRunner = processRunner;
        this.properties = properties;
    }

    public boolean available() {
        return processRunner.commandExists(properties.getTools().getNmapPath());
    }

    public List<FindingDraft> scan(String host, String ports) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!available() || host == null || host.isBlank()) return findings;
        String tool = properties.getTools().getNmapPath();
        List<String> cmd = new ArrayList<>();
        cmd.add(tool);
        cmd.add("-Pn");
        cmd.add("-sT");
        if (ports != null && !ports.isBlank()) {
            cmd.add("-p");
            cmd.add(ports);
        } else {
            cmd.add("--top-ports");
            cmd.add("100");
        }
        cmd.add(host);
        ProcessRunner.ProcessOutcome out = processRunner.run(cmd, 180);
        String text = (out.stdout() == null ? "" : out.stdout()) + "\n" + (out.stderr() == null ? "" : out.stderr());
        Matcher m = PORT_LINE.matcher(text);
        while (m.find()) {
            int port = Integer.parseInt(m.group(1));
            String proto = m.group(2);
            String service = m.group(3);
            Severity sev = sensitive(port) ? Severity.HIGH : Severity.MEDIUM;
            findings.add(new FindingDraft()
                    .setTitle("Open port detected: " + port + "/" + proto + " (" + service + ")")
                    .setDescription("nmap reported " + port + "/" + proto + " open with service hint " + service + ".")
                    .setSeverity(sev)
                    .setCategory(FindingCategory.NETWORK)
                    .setSubCategory("OPEN_PORT")
                    .setLocation(host + ":" + port)
                    .setRemediation("Restrict exposure with firewall/SG; disable unused services.")
                    .setEngineUsed("nmap")
                    .setRawTool("nmap")
                    .setFingerprint("nmap|" + host + "|" + port + "|" + proto));
        }
        return findings;
    }

    private boolean sensitive(int port) {
        return port == 22 || port == 23 || port == 3389 || port == 3306 || port == 5432
                || port == 6379 || port == 27017 || port == 9200 || port == 445 || port == 1433;
    }
}
