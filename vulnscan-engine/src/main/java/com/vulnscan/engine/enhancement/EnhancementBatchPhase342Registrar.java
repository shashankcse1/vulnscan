package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 342 (E3573–E3583). */
@Component
public class EnhancementBatchPhase342Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase342Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(342, 3573, 3583, 899,
                List.of("E3573", "E3574", "E3575", "E3576", "E3577", "E3578", "E3579", "E3580", "E3581", "E3582", "E3583"));
    }
}
