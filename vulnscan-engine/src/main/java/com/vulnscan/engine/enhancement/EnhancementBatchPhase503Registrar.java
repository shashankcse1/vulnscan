package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 503 (E5344–E5354). */
@Component
public class EnhancementBatchPhase503Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase503Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(503, 5344, 5354, 1060,
                List.of("E5344", "E5345", "E5346", "E5347", "E5348", "E5349", "E5350", "E5351", "E5352", "E5353", "E5354"));
    }
}
