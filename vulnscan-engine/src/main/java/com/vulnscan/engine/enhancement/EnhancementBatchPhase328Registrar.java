package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 328 (E3419–E3429). */
@Component
public class EnhancementBatchPhase328Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase328Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(328, 3419, 3429, 885,
                List.of("E3419", "E3420", "E3421", "E3422", "E3423", "E3424", "E3425", "E3426", "E3427", "E3428", "E3429"));
    }
}
