package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 341 (E3562–E3572). */
@Component
public class EnhancementBatchPhase341Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase341Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(341, 3562, 3572, 898,
                List.of("E3562", "E3563", "E3564", "E3565", "E3566", "E3567", "E3568", "E3569", "E3570", "E3571", "E3572"));
    }
}
