package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 287 (E2991–E3000). */
@Component
public class EnhancementBatchPhase287Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase287Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(287, 2991, 3000, 831,
                List.of("E2991", "E2992", "E2993", "E2994", "E2995", "E2996", "E2997", "E2998", "E2999", "E3000"));
    }
}
