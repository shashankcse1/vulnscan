package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 369 (E3870–E3880). */
@Component
public class EnhancementBatchPhase369Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase369Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(369, 3870, 3880, 926,
                List.of("E3870", "E3871", "E3872", "E3873", "E3874", "E3875", "E3876", "E3877", "E3878", "E3879", "E3880"));
    }
}
