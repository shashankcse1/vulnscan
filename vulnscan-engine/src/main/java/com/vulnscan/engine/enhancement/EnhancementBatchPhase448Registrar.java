package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 448 (E4739–E4749). */
@Component
public class EnhancementBatchPhase448Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase448Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(448, 4739, 4749, 1005,
                List.of("E4739", "E4740", "E4741", "E4742", "E4743", "E4744", "E4745", "E4746", "E4747", "E4748", "E4749"));
    }
}
