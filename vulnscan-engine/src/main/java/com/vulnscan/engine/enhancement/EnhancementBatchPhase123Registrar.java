package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 123 (E1199–E1209). */
@Component
public class EnhancementBatchPhase123Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase123Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(123, 1199, 1209, 654,
                List.of("E1199", "E1200", "E1201", "E1202", "E1203", "E1204", "E1205", "E1206", "E1207", "E1208", "E1209"));
    }
}
