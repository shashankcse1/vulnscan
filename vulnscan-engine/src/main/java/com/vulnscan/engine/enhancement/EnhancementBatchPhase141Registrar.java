package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 141 (E1397–E1407). */
@Component
public class EnhancementBatchPhase141Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase141Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(141, 1397, 1407, 672,
                List.of("E1397", "E1398", "E1399", "E1400", "E1401", "E1402", "E1403", "E1404", "E1405", "E1406", "E1407"));
    }
}
