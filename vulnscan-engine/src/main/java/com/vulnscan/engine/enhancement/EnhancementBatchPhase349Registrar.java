package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 349 (E3650–E3660). */
@Component
public class EnhancementBatchPhase349Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase349Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(349, 3650, 3660, 906,
                List.of("E3650", "E3651", "E3652", "E3653", "E3654", "E3655", "E3656", "E3657", "E3658", "E3659", "E3660"));
    }
}
