package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 568 (E6059–E6069). */
@Component
public class EnhancementBatchPhase568Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase568Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(568, 6059, 6069, 1125,
                List.of("E6059", "E6060", "E6061", "E6062", "E6063", "E6064", "E6065", "E6066", "E6067", "E6068", "E6069"));
    }
}
