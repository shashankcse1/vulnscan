package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 356 (E3727–E3737). */
@Component
public class EnhancementBatchPhase356Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase356Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(356, 3727, 3737, 913,
                List.of("E3727", "E3728", "E3729", "E3730", "E3731", "E3732", "E3733", "E3734", "E3735", "E3736", "E3737"));
    }
}
