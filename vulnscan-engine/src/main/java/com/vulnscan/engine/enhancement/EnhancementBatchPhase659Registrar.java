package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 659 (E7060–E7070). */
@Component
public class EnhancementBatchPhase659Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase659Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(659, 7060, 7070, 1216,
                List.of("E7060", "E7061", "E7062", "E7063", "E7064", "E7065", "E7066", "E7067", "E7068", "E7069", "E7070"));
    }
}
