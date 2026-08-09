package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 532 (E5663–E5673). */
@Component
public class EnhancementBatchPhase532Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase532Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(532, 5663, 5673, 1089,
                List.of("E5663", "E5664", "E5665", "E5666", "E5667", "E5668", "E5669", "E5670", "E5671", "E5672", "E5673"));
    }
}
