package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 614 (E6565–E6575). */
@Component
public class EnhancementBatchPhase614Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase614Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(614, 6565, 6575, 1171,
                List.of("E6565", "E6566", "E6567", "E6568", "E6569", "E6570", "E6571", "E6572", "E6573", "E6574", "E6575"));
    }
}
