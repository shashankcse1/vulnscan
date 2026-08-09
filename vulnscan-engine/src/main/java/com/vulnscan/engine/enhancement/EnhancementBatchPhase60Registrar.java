package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 60 (E0522–E0532). */
@Component
public class EnhancementBatchPhase60Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase60Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(60, 522, 532, 578,
                List.of("E0522", "E0523", "E0524", "E0525", "E0526", "E0527", "E0528", "E0529", "E0530", "E0531", "E0532"));
    }
}
