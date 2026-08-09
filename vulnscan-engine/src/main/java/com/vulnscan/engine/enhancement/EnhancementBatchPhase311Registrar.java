package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 311 (E3232–E3242). */
@Component
public class EnhancementBatchPhase311Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase311Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(311, 3232, 3242, 868,
                List.of("E3232", "E3233", "E3234", "E3235", "E3236", "E3237", "E3238", "E3239", "E3240", "E3241", "E3242"));
    }
}
