package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 558 (E5949–E5959). */
@Component
public class EnhancementBatchPhase558Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase558Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(558, 5949, 5959, 1115,
                List.of("E5949", "E5950", "E5951", "E5952", "E5953", "E5954", "E5955", "E5956", "E5957", "E5958", "E5959"));
    }
}
