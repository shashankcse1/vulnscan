package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 270 (E2804–E2814). */
@Component
public class EnhancementBatchPhase270Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase270Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(270, 2804, 2814, 814,
                List.of("E2804", "E2805", "E2806", "E2807", "E2808", "E2809", "E2810", "E2811", "E2812", "E2813", "E2814"));
    }
}
