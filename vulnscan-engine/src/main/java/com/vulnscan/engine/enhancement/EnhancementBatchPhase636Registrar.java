package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 636 (E6807–E6817). */
@Component
public class EnhancementBatchPhase636Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase636Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(636, 6807, 6817, 1193,
                List.of("E6807", "E6808", "E6809", "E6810", "E6811", "E6812", "E6813", "E6814", "E6815", "E6816", "E6817"));
    }
}
