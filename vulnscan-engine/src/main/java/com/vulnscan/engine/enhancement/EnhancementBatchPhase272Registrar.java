package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 272 (E2826–E2836). */
@Component
public class EnhancementBatchPhase272Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase272Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(272, 2826, 2836, 816,
                List.of("E2826", "E2827", "E2828", "E2829", "E2830", "E2831", "E2832", "E2833", "E2834", "E2835", "E2836"));
    }
}
