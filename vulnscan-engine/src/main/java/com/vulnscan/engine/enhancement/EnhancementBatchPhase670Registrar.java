package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 670 (E7181–E7191). */
@Component
public class EnhancementBatchPhase670Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase670Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(670, 7181, 7191, 1227,
                List.of("E7181", "E7182", "E7183", "E7184", "E7185", "E7186", "E7187", "E7188", "E7189", "E7190", "E7191"));
    }
}
