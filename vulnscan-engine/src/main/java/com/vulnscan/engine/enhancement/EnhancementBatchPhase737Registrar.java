package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 737 (E7918–E7928). */
@Component
public class EnhancementBatchPhase737Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase737Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(737, 7918, 7928, 1294,
                List.of("E7918", "E7919", "E7920", "E7921", "E7922", "E7923", "E7924", "E7925", "E7926", "E7927", "E7928"));
    }
}
