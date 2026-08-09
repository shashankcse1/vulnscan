package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 672 (E7203–E7213). */
@Component
public class EnhancementBatchPhase672Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase672Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(672, 7203, 7213, 1229,
                List.of("E7203", "E7204", "E7205", "E7206", "E7207", "E7208", "E7209", "E7210", "E7211", "E7212", "E7213"));
    }
}
