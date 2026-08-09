package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 44 (E0346–E0356). */
@Component
public class EnhancementBatchPhase44Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase44Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(44, 346, 356, 562,
                List.of("E0346", "E0347", "E0348", "E0349", "E0350", "E0351", "E0352", "E0353", "E0354", "E0355", "E0356"));
    }
}
