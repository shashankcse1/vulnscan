package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 268 (E2782–E2792). */
@Component
public class EnhancementBatchPhase268Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase268Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(268, 2782, 2792, 812,
                List.of("E2782", "E2783", "E2784", "E2785", "E2786", "E2787", "E2788", "E2789", "E2790", "E2791", "E2792"));
    }
}
