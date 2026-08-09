package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 18 (E0060–E0070). */
@Component
public class EnhancementBatchPhase18Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase18Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(18, 60, 70, 536,
                List.of("E0060", "E0061", "E0062", "E0063", "E0064", "E0065", "E0066", "E0067", "E0068", "E0069", "E0070"));
    }
}
