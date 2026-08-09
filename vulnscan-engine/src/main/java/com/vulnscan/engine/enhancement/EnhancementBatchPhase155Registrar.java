package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 155 (E1551–E1561). */
@Component
public class EnhancementBatchPhase155Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase155Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(155, 1551, 1561, 686,
                List.of("E1551", "E1552", "E1553", "E1554", "E1555", "E1556", "E1557", "E1558", "E1559", "E1560", "E1561"));
    }
}
