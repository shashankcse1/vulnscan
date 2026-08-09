package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 490 (E5201–E5211). */
@Component
public class EnhancementBatchPhase490Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase490Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(490, 5201, 5211, 1047,
                List.of("E5201", "E5202", "E5203", "E5204", "E5205", "E5206", "E5207", "E5208", "E5209", "E5210", "E5211"));
    }
}
