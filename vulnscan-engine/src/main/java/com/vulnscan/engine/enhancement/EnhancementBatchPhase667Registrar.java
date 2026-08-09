package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 667 (E7148–E7158). */
@Component
public class EnhancementBatchPhase667Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase667Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(667, 7148, 7158, 1224,
                List.of("E7148", "E7149", "E7150", "E7151", "E7152", "E7153", "E7154", "E7155", "E7156", "E7157", "E7158"));
    }
}
