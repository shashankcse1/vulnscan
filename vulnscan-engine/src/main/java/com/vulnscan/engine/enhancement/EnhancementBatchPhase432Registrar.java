package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 432 (E4563–E4573). */
@Component
public class EnhancementBatchPhase432Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase432Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(432, 4563, 4573, 989,
                List.of("E4563", "E4564", "E4565", "E4566", "E4567", "E4568", "E4569", "E4570", "E4571", "E4572", "E4573"));
    }
}
