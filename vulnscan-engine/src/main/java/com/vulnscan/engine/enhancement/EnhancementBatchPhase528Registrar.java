package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 528 (E5619–E5629). */
@Component
public class EnhancementBatchPhase528Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase528Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(528, 5619, 5629, 1085,
                List.of("E5619", "E5620", "E5621", "E5622", "E5623", "E5624", "E5625", "E5626", "E5627", "E5628", "E5629"));
    }
}
