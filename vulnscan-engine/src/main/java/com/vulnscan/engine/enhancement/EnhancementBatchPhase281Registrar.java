package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 281 (E2925–E2935). */
@Component
public class EnhancementBatchPhase281Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase281Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(281, 2925, 2935, 825,
                List.of("E2925", "E2926", "E2927", "E2928", "E2929", "E2930", "E2931", "E2932", "E2933", "E2934", "E2935"));
    }
}
