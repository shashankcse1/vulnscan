package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 271 (E2815–E2825). */
@Component
public class EnhancementBatchPhase271Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase271Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(271, 2815, 2825, 815,
                List.of("E2815", "E2816", "E2817", "E2818", "E2819", "E2820", "E2821", "E2822", "E2823", "E2824", "E2825"));
    }
}
