package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 31 (E0203–E0213). */
@Component
public class EnhancementBatchPhase31Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase31Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(31, 203, 213, 549,
                List.of("E0203", "E0204", "E0205", "E0206", "E0207", "E0208", "E0209", "E0210", "E0211", "E0212", "E0213"));
    }
}
