package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 516 (E5487–E5497). */
@Component
public class EnhancementBatchPhase516Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase516Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(516, 5487, 5497, 1073,
                List.of("E5487", "E5488", "E5489", "E5490", "E5491", "E5492", "E5493", "E5494", "E5495", "E5496", "E5497"));
    }
}
