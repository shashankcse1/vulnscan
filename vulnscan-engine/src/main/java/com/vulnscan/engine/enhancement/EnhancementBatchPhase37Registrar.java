package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 37 (E0269–E0279). */
@Component
public class EnhancementBatchPhase37Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase37Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(37, 269, 279, 555,
                List.of("E0269", "E0270", "E0271", "E0272", "E0273", "E0274", "E0275", "E0276", "E0277", "E0278", "E0279"));
    }
}
