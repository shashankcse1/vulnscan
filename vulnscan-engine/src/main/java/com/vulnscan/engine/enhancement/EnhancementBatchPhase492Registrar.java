package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 492 (E5223–E5233). */
@Component
public class EnhancementBatchPhase492Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase492Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(492, 5223, 5233, 1049,
                List.of("E5223", "E5224", "E5225", "E5226", "E5227", "E5228", "E5229", "E5230", "E5231", "E5232", "E5233"));
    }
}
