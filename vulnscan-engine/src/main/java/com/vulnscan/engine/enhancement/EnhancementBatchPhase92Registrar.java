package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 92 (E0874–E0884). */
@Component
public class EnhancementBatchPhase92Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase92Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(92, 874, 884, 610,
                List.of("E0874", "E0875", "E0876", "E0877", "E0878", "E0879", "E0880", "E0881", "E0882", "E0883", "E0884"));
    }
}
