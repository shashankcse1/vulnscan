package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 273 (E2837–E2847). */
@Component
public class EnhancementBatchPhase273Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase273Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(273, 2837, 2847, 817,
                List.of("E2837", "E2838", "E2839", "E2840", "E2841", "E2842", "E2843", "E2844", "E2845", "E2846", "E2847"));
    }
}
