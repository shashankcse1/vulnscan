package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 260 (E2694–E2704). */
@Component
public class EnhancementBatchPhase260Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase260Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(260, 2694, 2704, 804,
                List.of("E2694", "E2695", "E2696", "E2697", "E2698", "E2699", "E2700", "E2701", "E2702", "E2703", "E2704"));
    }
}
