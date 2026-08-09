package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 298 (E3089–E3099). */
@Component
public class EnhancementBatchPhase298Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase298Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(298, 3089, 3099, 855,
                List.of("E3089", "E3090", "E3091", "E3092", "E3093", "E3094", "E3095", "E3096", "E3097", "E3098", "E3099"));
    }
}
