package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 33 (E0225–E0235). */
@Component
public class EnhancementBatchPhase33Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase33Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(33, 225, 235, 551,
                List.of("E0225", "E0226", "E0227", "E0228", "E0229", "E0230", "E0231", "E0232", "E0233", "E0234", "E0235"));
    }
}
