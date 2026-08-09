package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 192 (E1958–E1968). */
@Component
public class EnhancementBatchPhase192Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase192Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(192, 1958, 1968, 723,
                List.of("E1958", "E1959", "E1960", "E1961", "E1962", "E1963", "E1964", "E1965", "E1966", "E1967", "E1968"));
    }
}
