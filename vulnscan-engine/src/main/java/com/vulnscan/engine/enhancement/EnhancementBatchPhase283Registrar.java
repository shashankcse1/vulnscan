package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 283 (E2947–E2957). */
@Component
public class EnhancementBatchPhase283Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase283Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(283, 2947, 2957, 827,
                List.of("E2947", "E2948", "E2949", "E2950", "E2951", "E2952", "E2953", "E2954", "E2955", "E2956", "E2957"));
    }
}
