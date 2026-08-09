package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 81 (E0753–E0763). */
@Component
public class EnhancementBatchPhase81Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase81Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(81, 753, 763, 599,
                List.of("E0753", "E0754", "E0755", "E0756", "E0757", "E0758", "E0759", "E0760", "E0761", "E0762", "E0763"));
    }
}
