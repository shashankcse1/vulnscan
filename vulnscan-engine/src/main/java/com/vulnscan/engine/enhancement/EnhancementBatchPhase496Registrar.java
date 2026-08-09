package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 496 (E5267–E5277). */
@Component
public class EnhancementBatchPhase496Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase496Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(496, 5267, 5277, 1053,
                List.of("E5267", "E5268", "E5269", "E5270", "E5271", "E5272", "E5273", "E5274", "E5275", "E5276", "E5277"));
    }
}
