package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 416 (E4387–E4397). */
@Component
public class EnhancementBatchPhase416Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase416Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(416, 4387, 4397, 973,
                List.of("E4387", "E4388", "E4389", "E4390", "E4391", "E4392", "E4393", "E4394", "E4395", "E4396", "E4397"));
    }
}
