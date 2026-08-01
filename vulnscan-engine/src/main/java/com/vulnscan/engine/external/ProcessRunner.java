package com.vulnscan.engine.external;

import org.springframework.stereotype.Component;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

@Component
public class ProcessRunner {

    public record ProcessOutcome(int exitCode, String stdout, String stderr, boolean timedOut) {
        public boolean success() {
            return !timedOut && exitCode == 0;
        }
    }

    public boolean commandExists(String command) {
        try {
            ProcessBuilder pb = new ProcessBuilder(command, "--version");
            pb.redirectErrorStream(true);
            Process process = pb.start();
            boolean finished = process.waitFor(5, TimeUnit.SECONDS);
            return finished && process.exitValue() == 0;
        } catch (Exception e) {
            try {
                ProcessBuilder pb = new ProcessBuilder("which", command);
                Process process = pb.start();
                boolean finished = process.waitFor(3, TimeUnit.SECONDS);
                return finished && process.exitValue() == 0;
            } catch (Exception ignored) {
                return false;
            }
        }
    }

    public ProcessOutcome run(List<String> command, long timeoutSeconds) {
        try {
            ProcessBuilder pb = new ProcessBuilder(command);
            pb.redirectErrorStream(false);
            Process process = pb.start();
            String stdout = readStream(process.getInputStream());
            String stderr = readStream(process.getErrorStream());
            boolean finished = process.waitFor(timeoutSeconds, TimeUnit.SECONDS);
            if (!finished) {
                process.destroyForcibly();
                return new ProcessOutcome(-1, stdout, stderr, true);
            }
            return new ProcessOutcome(process.exitValue(), stdout, stderr, false);
        } catch (Exception e) {
            return new ProcessOutcome(-1, "", e.getMessage(), false);
        }
    }

    private String readStream(java.io.InputStream stream) throws Exception {
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
            List<String> lines = new ArrayList<>();
            String line;
            while ((line = reader.readLine()) != null) {
                lines.add(line);
            }
            return String.join("\n", lines);
        }
    }
}
