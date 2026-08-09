package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 571 (E6092–E6102). */
@Component
public class EnhancementBatchPhase571Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase571Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(571, 6092, 6102, 1128,
                List.of("E6092", "E6093", "E6094", "E6095", "E6096", "E6097", "E6098", "E6099", "E6100", "E6101", "E6102"));
    }
}
