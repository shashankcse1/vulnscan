package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 719 (E7720–E7730). */
@Component
public class EnhancementBatchPhase719Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase719Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(719, 7720, 7730, 1276,
                List.of("E7720", "E7721", "E7722", "E7723", "E7724", "E7725", "E7726", "E7727", "E7728", "E7729", "E7730"));
    }
}
