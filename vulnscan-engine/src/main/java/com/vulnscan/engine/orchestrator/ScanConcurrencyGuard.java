package com.vulnscan.engine.orchestrator;

import com.vulnscan.engine.config.VulnScanProperties;
import org.springframework.stereotype.Component;

import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

@Component
public class ScanConcurrencyGuard {

    private final Semaphore semaphore;

    public ScanConcurrencyGuard(VulnScanProperties properties) {
        int permits = Math.max(1, properties.getScan().getMaxConcurrent());
        this.semaphore = new Semaphore(permits);
    }

    public void acquire() {
        try {
            if (!semaphore.tryAcquire(2, TimeUnit.MINUTES)) {
                throw new IllegalStateException("Too many concurrent scans; retry later");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted waiting for scan slot");
        }
    }

    public void release() {
        semaphore.release();
    }
}
