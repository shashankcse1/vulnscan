package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 173 (E1749–E1759). */
@Component
public class EnhancementBatchPhase173Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase173Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(173, 1749, 1759, 704,
                List.of("E1749", "E1750", "E1751", "E1752", "E1753", "E1754", "E1755", "E1756", "E1757", "E1758", "E1759"));
    }
}
