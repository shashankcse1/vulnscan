package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 321 (E3342–E3352). */
@Component
public class EnhancementBatchPhase321Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase321Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(321, 3342, 3352, 878,
                List.of("E3342", "E3343", "E3344", "E3345", "E3346", "E3347", "E3348", "E3349", "E3350", "E3351", "E3352"));
    }
}
