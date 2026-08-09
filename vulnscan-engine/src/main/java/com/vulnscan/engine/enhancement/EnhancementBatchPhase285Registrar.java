package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 285 (E2969–E2979). */
@Component
public class EnhancementBatchPhase285Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase285Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(285, 2969, 2979, 829,
                List.of("E2969", "E2970", "E2971", "E2972", "E2973", "E2974", "E2975", "E2976", "E2977", "E2978", "E2979"));
    }
}
