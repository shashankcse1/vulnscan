package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 156 (E1562–E1572). */
@Component
public class EnhancementBatchPhase156Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase156Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(156, 1562, 1572, 687,
                List.of("E1562", "E1563", "E1564", "E1565", "E1566", "E1567", "E1568", "E1569", "E1570", "E1571", "E1572"));
    }
}
