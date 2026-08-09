package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 685 (E7346–E7356). */
@Component
public class EnhancementBatchPhase685Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase685Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(685, 7346, 7356, 1242,
                List.of("E7346", "E7347", "E7348", "E7349", "E7350", "E7351", "E7352", "E7353", "E7354", "E7355", "E7356"));
    }
}
