package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 144 (E1430–E1440). */
@Component
public class EnhancementBatchPhase144Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase144Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(144, 1430, 1440, 675,
                List.of("E1430", "E1431", "E1432", "E1433", "E1434", "E1435", "E1436", "E1437", "E1438", "E1439", "E1440"));
    }
}
