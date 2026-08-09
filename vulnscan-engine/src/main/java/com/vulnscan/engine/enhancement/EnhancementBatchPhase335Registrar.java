package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 335 (E3496–E3506). */
@Component
public class EnhancementBatchPhase335Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase335Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(335, 3496, 3506, 892,
                List.of("E3496", "E3497", "E3498", "E3499", "E3500", "E3501", "E3502", "E3503", "E3504", "E3505", "E3506"));
    }
}
