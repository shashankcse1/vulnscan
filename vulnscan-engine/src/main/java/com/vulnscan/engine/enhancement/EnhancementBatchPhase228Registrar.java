package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 228 (E2342–E2352). */
@Component
public class EnhancementBatchPhase228Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase228Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(228, 2342, 2352, 772,
                List.of("E2342", "E2343", "E2344", "E2345", "E2346", "E2347", "E2348", "E2349", "E2350", "E2351", "E2352"));
    }
}
