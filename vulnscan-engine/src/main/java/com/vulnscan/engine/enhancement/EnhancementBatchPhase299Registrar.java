package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 299 (E3100–E3110). */
@Component
public class EnhancementBatchPhase299Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase299Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(299, 3100, 3110, 856,
                List.of("E3100", "E3101", "E3102", "E3103", "E3104", "E3105", "E3106", "E3107", "E3108", "E3109", "E3110"));
    }
}
