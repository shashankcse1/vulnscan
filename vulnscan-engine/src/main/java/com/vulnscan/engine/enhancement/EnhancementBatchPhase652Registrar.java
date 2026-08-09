package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 652 (E6983–E6993). */
@Component
public class EnhancementBatchPhase652Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase652Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(652, 6983, 6993, 1209,
                List.of("E6983", "E6984", "E6985", "E6986", "E6987", "E6988", "E6989", "E6990", "E6991", "E6992", "E6993"));
    }
}
