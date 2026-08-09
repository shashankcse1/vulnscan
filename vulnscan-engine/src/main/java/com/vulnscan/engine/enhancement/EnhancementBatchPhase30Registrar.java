package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 30 (E0192–E0202). */
@Component
public class EnhancementBatchPhase30Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase30Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(30, 192, 202, 548,
                List.of("E0192", "E0193", "E0194", "E0195", "E0196", "E0197", "E0198", "E0199", "E0200", "E0201", "E0202"));
    }
}
