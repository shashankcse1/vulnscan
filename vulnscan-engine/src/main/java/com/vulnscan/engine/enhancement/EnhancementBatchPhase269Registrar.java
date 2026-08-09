package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 269 (E2793–E2803). */
@Component
public class EnhancementBatchPhase269Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase269Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(269, 2793, 2803, 813,
                List.of("E2793", "E2794", "E2795", "E2796", "E2797", "E2798", "E2799", "E2800", "E2801", "E2802", "E2803"));
    }
}
