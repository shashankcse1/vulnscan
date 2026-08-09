package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 148 (E1474–E1484). */
@Component
public class EnhancementBatchPhase148Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase148Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(148, 1474, 1484, 679,
                List.of("E1474", "E1475", "E1476", "E1477", "E1478", "E1479", "E1480", "E1481", "E1482", "E1483", "E1484"));
    }
}
