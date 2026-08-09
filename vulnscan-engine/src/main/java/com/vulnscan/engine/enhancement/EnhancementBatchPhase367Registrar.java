package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 367 (E3848–E3858). */
@Component
public class EnhancementBatchPhase367Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase367Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(367, 3848, 3858, 924,
                List.of("E3848", "E3849", "E3850", "E3851", "E3852", "E3853", "E3854", "E3855", "E3856", "E3857", "E3858"));
    }
}
