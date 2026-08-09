package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 41 (E0313–E0323). */
@Component
public class EnhancementBatchPhase41Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase41Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(41, 313, 323, 559,
                List.of("E0313", "E0314", "E0315", "E0316", "E0317", "E0318", "E0319", "E0320", "E0321", "E0322", "E0323"));
    }
}
