package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 255 (E2639–E2649). */
@Component
public class EnhancementBatchPhase255Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase255Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(255, 2639, 2649, 799,
                List.of("E2639", "E2640", "E2641", "E2642", "E2643", "E2644", "E2645", "E2646", "E2647", "E2648", "E2649"));
    }
}
