package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 15 (E0027–E0037). */
@Component
public class EnhancementBatchPhase15Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase15Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(15, 27, 37, 533,
                List.of("E0027", "E0028", "E0029", "E0030", "E0031", "E0032", "E0033", "E0034", "E0035", "E0036", "E0037"));
    }
}
