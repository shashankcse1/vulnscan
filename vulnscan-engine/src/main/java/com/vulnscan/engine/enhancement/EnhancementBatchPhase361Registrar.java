package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 361 (E3782–E3792). */
@Component
public class EnhancementBatchPhase361Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase361Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(361, 3782, 3792, 918,
                List.of("E3782", "E3783", "E3784", "E3785", "E3786", "E3787", "E3788", "E3789", "E3790", "E3791", "E3792"));
    }
}
