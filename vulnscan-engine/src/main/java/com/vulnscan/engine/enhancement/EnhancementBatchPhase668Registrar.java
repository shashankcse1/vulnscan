package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 668 (E7159–E7169). */
@Component
public class EnhancementBatchPhase668Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase668Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(668, 7159, 7169, 1225,
                List.of("E7159", "E7160", "E7161", "E7162", "E7163", "E7164", "E7165", "E7166", "E7167", "E7168", "E7169"));
    }
}
