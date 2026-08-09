package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 90 (E0852–E0862). */
@Component
public class EnhancementBatchPhase90Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase90Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(90, 852, 862, 608,
                List.of("E0852", "E0853", "E0854", "E0855", "E0856", "E0857", "E0858", "E0859", "E0860", "E0861", "E0862"));
    }
}
