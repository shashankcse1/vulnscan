package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 354 (E3705–E3715). */
@Component
public class EnhancementBatchPhase354Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase354Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(354, 3705, 3715, 911,
                List.of("E3705", "E3706", "E3707", "E3708", "E3709", "E3710", "E3711", "E3712", "E3713", "E3714", "E3715"));
    }
}
