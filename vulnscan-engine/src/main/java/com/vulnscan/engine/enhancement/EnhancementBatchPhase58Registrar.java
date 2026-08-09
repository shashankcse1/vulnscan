package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 58 (E0500–E0510). */
@Component
public class EnhancementBatchPhase58Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase58Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(58, 500, 510, 576,
                List.of("E0500", "E0501", "E0502", "E0503", "E0504", "E0505", "E0506", "E0507", "E0508", "E0509", "E0510"));
    }
}
