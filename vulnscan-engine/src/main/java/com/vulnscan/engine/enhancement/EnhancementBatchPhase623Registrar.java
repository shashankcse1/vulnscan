package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 623 (E6664–E6674). */
@Component
public class EnhancementBatchPhase623Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase623Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(623, 6664, 6674, 1180,
                List.of("E6664", "E6665", "E6666", "E6667", "E6668", "E6669", "E6670", "E6671", "E6672", "E6673", "E6674"));
    }
}
