package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 76 (E0698–E0708). */
@Component
public class EnhancementBatchPhase76Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase76Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(76, 698, 708, 594,
                List.of("E0698", "E0699", "E0700", "E0701", "E0702", "E0703", "E0704", "E0705", "E0706", "E0707", "E0708"));
    }
}
