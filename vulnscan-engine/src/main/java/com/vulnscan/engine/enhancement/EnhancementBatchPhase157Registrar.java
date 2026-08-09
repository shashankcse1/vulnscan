package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 157 (E1573–E1583). */
@Component
public class EnhancementBatchPhase157Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase157Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(157, 1573, 1583, 688,
                List.of("E1573", "E1574", "E1575", "E1576", "E1577", "E1578", "E1579", "E1580", "E1581", "E1582", "E1583"));
    }
}
