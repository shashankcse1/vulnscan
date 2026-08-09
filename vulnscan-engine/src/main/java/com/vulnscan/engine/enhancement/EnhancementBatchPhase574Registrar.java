package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 574 (E6125–E6135). */
@Component
public class EnhancementBatchPhase574Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase574Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(574, 6125, 6135, 1131,
                List.of("E6125", "E6126", "E6127", "E6128", "E6129", "E6130", "E6131", "E6132", "E6133", "E6134", "E6135"));
    }
}
