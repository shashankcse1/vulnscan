package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 454 (E4805–E4815). */
@Component
public class EnhancementBatchPhase454Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase454Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(454, 4805, 4815, 1011,
                List.of("E4805", "E4806", "E4807", "E4808", "E4809", "E4810", "E4811", "E4812", "E4813", "E4814", "E4815"));
    }
}
