package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 234 (E2408–E2418). */
@Component
public class EnhancementBatchPhase234Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase234Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(234, 2408, 2418, 778,
                List.of("E2408", "E2409", "E2410", "E2411", "E2412", "E2413", "E2414", "E2415", "E2416", "E2417", "E2418"));
    }
}
