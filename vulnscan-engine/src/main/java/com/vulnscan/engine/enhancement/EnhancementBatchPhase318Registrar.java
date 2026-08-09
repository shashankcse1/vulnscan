package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 318 (E3309–E3319). */
@Component
public class EnhancementBatchPhase318Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase318Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(318, 3309, 3319, 875,
                List.of("E3309", "E3310", "E3311", "E3312", "E3313", "E3314", "E3315", "E3316", "E3317", "E3318", "E3319"));
    }
}
