package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 456 (E4827–E4837). */
@Component
public class EnhancementBatchPhase456Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase456Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(456, 4827, 4837, 1013,
                List.of("E4827", "E4828", "E4829", "E4830", "E4831", "E4832", "E4833", "E4834", "E4835", "E4836", "E4837"));
    }
}
