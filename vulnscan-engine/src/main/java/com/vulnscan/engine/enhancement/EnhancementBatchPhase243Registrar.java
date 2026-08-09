package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 243 (E2507–E2517). */
@Component
public class EnhancementBatchPhase243Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase243Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(243, 2507, 2517, 787,
                List.of("E2507", "E2508", "E2509", "E2510", "E2511", "E2512", "E2513", "E2514", "E2515", "E2516", "E2517"));
    }
}
