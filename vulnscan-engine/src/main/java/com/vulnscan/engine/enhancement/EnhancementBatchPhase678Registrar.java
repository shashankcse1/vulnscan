package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 678 (E7269–E7279). */
@Component
public class EnhancementBatchPhase678Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase678Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(678, 7269, 7279, 1235,
                List.of("E7269", "E7270", "E7271", "E7272", "E7273", "E7274", "E7275", "E7276", "E7277", "E7278", "E7279"));
    }
}
