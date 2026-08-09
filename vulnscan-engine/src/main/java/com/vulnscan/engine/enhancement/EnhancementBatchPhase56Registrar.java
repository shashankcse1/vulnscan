package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 56 (E0478–E0488). */
@Component
public class EnhancementBatchPhase56Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase56Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(56, 478, 488, 574,
                List.of("E0478", "E0479", "E0480", "E0481", "E0482", "E0483", "E0484", "E0485", "E0486", "E0487", "E0488"));
    }
}
