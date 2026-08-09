package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 297 (E3078–E3088). */
@Component
public class EnhancementBatchPhase297Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase297Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(297, 3078, 3088, 854,
                List.of("E3078", "E3079", "E3080", "E3081", "E3082", "E3083", "E3084", "E3085", "E3086", "E3087", "E3088"));
    }
}
