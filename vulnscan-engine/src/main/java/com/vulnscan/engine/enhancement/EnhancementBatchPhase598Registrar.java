package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 598 (E6389–E6399). */
@Component
public class EnhancementBatchPhase598Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase598Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(598, 6389, 6399, 1155,
                List.of("E6389", "E6390", "E6391", "E6392", "E6393", "E6394", "E6395", "E6396", "E6397", "E6398", "E6399"));
    }
}
