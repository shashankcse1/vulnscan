package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 72 (E0654–E0664). */
@Component
public class EnhancementBatchPhase72Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase72Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(72, 654, 664, 590,
                List.of("E0654", "E0655", "E0656", "E0657", "E0658", "E0659", "E0660", "E0661", "E0662", "E0663", "E0664"));
    }
}
