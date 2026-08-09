package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 150 (E1496–E1506). */
@Component
public class EnhancementBatchPhase150Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase150Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(150, 1496, 1506, 681,
                List.of("E1496", "E1497", "E1498", "E1499", "E1500", "E1501", "E1502", "E1503", "E1504", "E1505", "E1506"));
    }
}
