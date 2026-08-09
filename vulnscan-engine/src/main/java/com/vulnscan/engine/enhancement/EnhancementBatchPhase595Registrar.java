package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 595 (E6356–E6366). */
@Component
public class EnhancementBatchPhase595Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase595Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(595, 6356, 6366, 1152,
                List.of("E6356", "E6357", "E6358", "E6359", "E6360", "E6361", "E6362", "E6363", "E6364", "E6365", "E6366"));
    }
}
