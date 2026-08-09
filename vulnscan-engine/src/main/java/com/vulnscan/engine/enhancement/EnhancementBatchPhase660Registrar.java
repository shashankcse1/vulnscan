package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 660 (E7071–E7081). */
@Component
public class EnhancementBatchPhase660Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase660Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(660, 7071, 7081, 1217,
                List.of("E7071", "E7072", "E7073", "E7074", "E7075", "E7076", "E7077", "E7078", "E7079", "E7080", "E7081"));
    }
}
