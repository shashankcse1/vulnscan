package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 267 (E2771–E2781). */
@Component
public class EnhancementBatchPhase267Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase267Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(267, 2771, 2781, 811,
                List.of("E2771", "E2772", "E2773", "E2774", "E2775", "E2776", "E2777", "E2778", "E2779", "E2780", "E2781"));
    }
}
