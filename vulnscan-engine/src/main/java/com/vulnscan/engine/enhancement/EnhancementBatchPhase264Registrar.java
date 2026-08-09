package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 264 (E2738–E2748). */
@Component
public class EnhancementBatchPhase264Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase264Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(264, 2738, 2748, 808,
                List.of("E2738", "E2739", "E2740", "E2741", "E2742", "E2743", "E2744", "E2745", "E2746", "E2747", "E2748"));
    }
}
