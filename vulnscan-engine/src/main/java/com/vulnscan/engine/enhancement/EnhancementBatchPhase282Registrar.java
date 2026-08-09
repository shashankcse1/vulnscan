package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 282 (E2936–E2946). */
@Component
public class EnhancementBatchPhase282Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase282Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(282, 2936, 2946, 826,
                List.of("E2936", "E2937", "E2938", "E2939", "E2940", "E2941", "E2942", "E2943", "E2944", "E2945", "E2946"));
    }
}
