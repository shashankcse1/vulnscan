package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 628 (E6719–E6729). */
@Component
public class EnhancementBatchPhase628Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase628Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(628, 6719, 6729, 1185,
                List.of("E6719", "E6720", "E6721", "E6722", "E6723", "E6724", "E6725", "E6726", "E6727", "E6728", "E6729"));
    }
}
