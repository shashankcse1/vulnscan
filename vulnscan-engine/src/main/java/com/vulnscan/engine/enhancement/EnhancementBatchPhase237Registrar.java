package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 237 (E2441–E2451). */
@Component
public class EnhancementBatchPhase237Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase237Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(237, 2441, 2451, 781,
                List.of("E2441", "E2442", "E2443", "E2444", "E2445", "E2446", "E2447", "E2448", "E2449", "E2450", "E2451"));
    }
}
