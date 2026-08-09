package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 232 (E2386–E2396). */
@Component
public class EnhancementBatchPhase232Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase232Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(232, 2386, 2396, 776,
                List.of("E2386", "E2387", "E2388", "E2389", "E2390", "E2391", "E2392", "E2393", "E2394", "E2395", "E2396"));
    }
}
