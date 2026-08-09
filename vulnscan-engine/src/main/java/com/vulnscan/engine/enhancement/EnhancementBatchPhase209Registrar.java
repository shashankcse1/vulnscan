package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 209 (E2133–E2143). */
@Component
public class EnhancementBatchPhase209Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase209Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(209, 2133, 2143, 753,
                List.of("E2133", "E2134", "E2135", "E2136", "E2137", "E2138", "E2139", "E2140", "E2141", "E2142", "E2143"));
    }
}
