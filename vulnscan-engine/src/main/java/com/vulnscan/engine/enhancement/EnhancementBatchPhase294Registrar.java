package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 294 (E3045–E3055). */
@Component
public class EnhancementBatchPhase294Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase294Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(294, 3045, 3055, 851,
                List.of("E3045", "E3046", "E3047", "E3048", "E3049", "E3050", "E3051", "E3052", "E3053", "E3054", "E3055"));
    }
}
