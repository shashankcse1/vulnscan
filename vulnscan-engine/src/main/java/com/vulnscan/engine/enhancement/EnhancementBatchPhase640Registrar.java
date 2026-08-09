package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 640 (E6851–E6861). */
@Component
public class EnhancementBatchPhase640Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase640Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(640, 6851, 6861, 1197,
                List.of("E6851", "E6852", "E6853", "E6854", "E6855", "E6856", "E6857", "E6858", "E6859", "E6860", "E6861"));
    }
}
