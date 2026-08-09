package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 64 (E0566–E0576). */
@Component
public class EnhancementBatchPhase64Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase64Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(64, 566, 576, 582,
                List.of("E0566", "E0567", "E0568", "E0569", "E0570", "E0571", "E0572", "E0573", "E0574", "E0575", "E0576"));
    }
}
