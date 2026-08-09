package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 733 (E7874–E7884). */
@Component
public class EnhancementBatchPhase733Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase733Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(733, 7874, 7884, 1290,
                List.of("E7874", "E7875", "E7876", "E7877", "E7878", "E7879", "E7880", "E7881", "E7882", "E7883", "E7884"));
    }
}
