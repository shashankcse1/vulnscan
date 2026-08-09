package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 304 (E3155–E3165). */
@Component
public class EnhancementBatchPhase304Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase304Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(304, 3155, 3165, 861,
                List.of("E3155", "E3156", "E3157", "E3158", "E3159", "E3160", "E3161", "E3162", "E3163", "E3164", "E3165"));
    }
}
