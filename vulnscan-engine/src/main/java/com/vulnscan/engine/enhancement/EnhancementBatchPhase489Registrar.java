package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 489 (E5190–E5200). */
@Component
public class EnhancementBatchPhase489Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase489Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(489, 5190, 5200, 1046,
                List.of("E5190", "E5191", "E5192", "E5193", "E5194", "E5195", "E5196", "E5197", "E5198", "E5199", "E5200"));
    }
}
