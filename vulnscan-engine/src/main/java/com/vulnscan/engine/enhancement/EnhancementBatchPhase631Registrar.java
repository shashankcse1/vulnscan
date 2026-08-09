package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 631 (E6752–E6762). */
@Component
public class EnhancementBatchPhase631Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase631Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(631, 6752, 6762, 1188,
                List.of("E6752", "E6753", "E6754", "E6755", "E6756", "E6757", "E6758", "E6759", "E6760", "E6761", "E6762"));
    }
}
