package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 319 (E3320–E3330). */
@Component
public class EnhancementBatchPhase319Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase319Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(319, 3320, 3330, 876,
                List.of("E3320", "E3321", "E3322", "E3323", "E3324", "E3325", "E3326", "E3327", "E3328", "E3329", "E3330"));
    }
}
