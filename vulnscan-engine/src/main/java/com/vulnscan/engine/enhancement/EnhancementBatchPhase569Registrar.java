package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 569 (E6070–E6080). */
@Component
public class EnhancementBatchPhase569Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase569Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(569, 6070, 6080, 1126,
                List.of("E6070", "E6071", "E6072", "E6073", "E6074", "E6075", "E6076", "E6077", "E6078", "E6079", "E6080"));
    }
}
