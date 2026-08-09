package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 478 (E5069–E5079). */
@Component
public class EnhancementBatchPhase478Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase478Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(478, 5069, 5079, 1035,
                List.of("E5069", "E5070", "E5071", "E5072", "E5073", "E5074", "E5075", "E5076", "E5077", "E5078", "E5079"));
    }
}
