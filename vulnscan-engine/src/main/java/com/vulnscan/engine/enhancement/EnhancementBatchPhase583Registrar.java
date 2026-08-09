package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 583 (E6224–E6234). */
@Component
public class EnhancementBatchPhase583Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase583Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(583, 6224, 6234, 1140,
                List.of("E6224", "E6225", "E6226", "E6227", "E6228", "E6229", "E6230", "E6231", "E6232", "E6233", "E6234"));
    }
}
