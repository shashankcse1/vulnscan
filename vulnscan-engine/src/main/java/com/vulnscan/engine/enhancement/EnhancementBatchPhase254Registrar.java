package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 254 (E2628–E2638). */
@Component
public class EnhancementBatchPhase254Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase254Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(254, 2628, 2638, 798,
                List.of("E2628", "E2629", "E2630", "E2631", "E2632", "E2633", "E2634", "E2635", "E2636", "E2637", "E2638"));
    }
}
