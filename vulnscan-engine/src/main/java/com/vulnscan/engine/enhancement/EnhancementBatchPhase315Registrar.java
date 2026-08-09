package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 315 (E3276–E3286). */
@Component
public class EnhancementBatchPhase315Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase315Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(315, 3276, 3286, 872,
                List.of("E3276", "E3277", "E3278", "E3279", "E3280", "E3281", "E3282", "E3283", "E3284", "E3285", "E3286"));
    }
}
