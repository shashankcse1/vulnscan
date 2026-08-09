package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 483 (E5124–E5134). */
@Component
public class EnhancementBatchPhase483Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase483Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(483, 5124, 5134, 1040,
                List.of("E5124", "E5125", "E5126", "E5127", "E5128", "E5129", "E5130", "E5131", "E5132", "E5133", "E5134"));
    }
}
