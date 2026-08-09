package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 326 (E3397–E3407). */
@Component
public class EnhancementBatchPhase326Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase326Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(326, 3397, 3407, 883,
                List.of("E3397", "E3398", "E3399", "E3400", "E3401", "E3402", "E3403", "E3404", "E3405", "E3406", "E3407"));
    }
}
