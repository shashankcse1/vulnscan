package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 449 (E4750–E4760). */
@Component
public class EnhancementBatchPhase449Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase449Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(449, 4750, 4760, 1006,
                List.of("E4750", "E4751", "E4752", "E4753", "E4754", "E4755", "E4756", "E4757", "E4758", "E4759", "E4760"));
    }
}
