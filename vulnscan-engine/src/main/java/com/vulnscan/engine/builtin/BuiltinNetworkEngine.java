package com.vulnscan.engine.builtin;

import com.vulnscan.core.domain.Exposure;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import org.springframework.stereotype.Component;

import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;

@Component
public class BuiltinNetworkEngine {

    private static final int[] DEFAULT_PORTS = {22, 80, 443, 8080, 8443, 3306, 5432, 6379, 27017};

    public List<FindingDraft> scanHost(String host, String portsOption) {
        List<FindingDraft> findings = new ArrayList<>();
        int[] ports = parsePorts(portsOption);
        for (int port : ports) {
            try (Socket socket = new Socket()) {
                socket.connect(new InetSocketAddress(host, port), 1200);
                Severity severity = switch (port) {
                    case 22, 3306, 5432, 6379, 27017 -> Severity.HIGH;
                    case 80, 8080 -> Severity.MEDIUM;
                    default -> Severity.LOW;
                };
                findings.add(new FindingDraft()
                        .setTitle("Open port " + port)
                        .setDescription("TCP connect succeeded to " + host + ":" + port)
                        .setSeverity(severity)
                        .setCategory(FindingCategory.NETWORK)
                        .setExposure(Exposure.UNKNOWN)
                        .setLocation(host + ":" + port)
                        .setRemediation("Restrict exposure with firewall / security groups if not required.")
                        .setEngineUsed("builtin-network@0.1")
                        .setRawTool("builtin-network")
                        .setFingerprint("net|" + host + "|" + port));

                if (port == 443 || port == 8443) {
                    findings.addAll(checkTls(host, port));
                }
            } catch (Exception ignored) {
                // closed / filtered
            }
        }
        if (findings.isEmpty()) {
            findings.add(new FindingDraft()
                    .setTitle("No open ports detected on common set")
                    .setDescription("Probed " + ports.length + " ports on " + host)
                    .setSeverity(Severity.INFO)
                    .setCategory(FindingCategory.INFO)
                    .setLocation(host)
                    .setEngineUsed("builtin-network@0.1")
                    .setRawTool("builtin-network"));
        }
        return findings;
    }

    private List<FindingDraft> checkTls(String host, int port) {
        List<FindingDraft> findings = new ArrayList<>();
        try (SSLSocket socket = (SSLSocket) SSLSocketFactory.getDefault().createSocket()) {
            socket.connect(new InetSocketAddress(host, port), 2000);
            socket.startHandshake();
            String protocol = socket.getSession().getProtocol();
            if (protocol != null && (protocol.contains("SSLv") || protocol.equals("TLSv1") || protocol.equals("TLSv1.1"))) {
                findings.add(new FindingDraft()
                        .setTitle("Weak TLS protocol: " + protocol)
                        .setSeverity(Severity.HIGH)
                        .setCategory(FindingCategory.NETWORK)
                        .setLocation(host + ":" + port)
                        .setRemediation("Disable TLS < 1.2")
                        .setEngineUsed("builtin-network@0.1")
                        .setRawTool("builtin-network")
                        .setFingerprint("tls|" + host + "|" + protocol));
            }
        } catch (Exception e) {
            findings.add(new FindingDraft()
                    .setTitle("TLS handshake issue")
                    .setDescription(e.getMessage())
                    .setSeverity(Severity.MEDIUM)
                    .setCategory(FindingCategory.NETWORK)
                    .setLocation(host + ":" + port)
                    .setEngineUsed("builtin-network@0.1")
                    .setRawTool("builtin-network"));
        }
        return findings;
    }

    private int[] parsePorts(String portsOption) {
        if (portsOption == null || portsOption.isBlank()) {
            return DEFAULT_PORTS;
        }
        String[] parts = portsOption.split(",");
        int[] ports = new int[parts.length];
        for (int i = 0; i < parts.length; i++) {
            ports[i] = Integer.parseInt(parts[i].trim());
        }
        return ports;
    }
}
