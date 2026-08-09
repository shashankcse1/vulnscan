package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 263 (E2727–E2737). */
@Component
public class EnhancementBatchPhase263Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase263Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(263, 2727, 2737, 807,
                List.of("E2727", "E2728", "E2729", "E2730", "E2731", "E2732", "E2733", "E2734", "E2735", "E2736", "E2737"));
    }
}
