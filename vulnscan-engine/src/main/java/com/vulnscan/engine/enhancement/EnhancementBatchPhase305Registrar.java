package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 305 (E3166–E3176). */
@Component
public class EnhancementBatchPhase305Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase305Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(305, 3166, 3176, 862,
                List.of("E3166", "E3167", "E3168", "E3169", "E3170", "E3171", "E3172", "E3173", "E3174", "E3175", "E3176"));
    }
}
