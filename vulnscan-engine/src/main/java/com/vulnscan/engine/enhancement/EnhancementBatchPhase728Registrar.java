package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 728 (E7819–E7829). */
@Component
public class EnhancementBatchPhase728Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase728Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(728, 7819, 7829, 1285,
                List.of("E7819", "E7820", "E7821", "E7822", "E7823", "E7824", "E7825", "E7826", "E7827", "E7828", "E7829"));
    }
}
