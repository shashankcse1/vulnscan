package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 533 (E5674–E5684). */
@Component
public class EnhancementBatchPhase533Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase533Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(533, 5674, 5684, 1090,
                List.of("E5674", "E5675", "E5676", "E5677", "E5678", "E5679", "E5680", "E5681", "E5682", "E5683", "E5684"));
    }
}
