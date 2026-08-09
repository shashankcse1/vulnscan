package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 674 (E7225–E7235). */
@Component
public class EnhancementBatchPhase674Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase674Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(674, 7225, 7235, 1231,
                List.of("E7225", "E7226", "E7227", "E7228", "E7229", "E7230", "E7231", "E7232", "E7233", "E7234", "E7235"));
    }
}
