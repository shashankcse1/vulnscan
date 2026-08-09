package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 300 (E3111–E3121). */
@Component
public class EnhancementBatchPhase300Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase300Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(300, 3111, 3121, 857,
                List.of("E3111", "E3112", "E3113", "E3114", "E3115", "E3116", "E3117", "E3118", "E3119", "E3120", "E3121"));
    }
}
