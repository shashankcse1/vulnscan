package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 605 (E6466–E6476). */
@Component
public class EnhancementBatchPhase605Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase605Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(605, 6466, 6476, 1162,
                List.of("E6466", "E6467", "E6468", "E6469", "E6470", "E6471", "E6472", "E6473", "E6474", "E6475", "E6476"));
    }
}
