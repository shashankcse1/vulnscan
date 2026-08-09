package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 154 (E1540–E1550). */
@Component
public class EnhancementBatchPhase154Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase154Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(154, 1540, 1550, 685,
                List.of("E1540", "E1541", "E1542", "E1543", "E1544", "E1545", "E1546", "E1547", "E1548", "E1549", "E1550"));
    }
}
