package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 581 (E6202–E6212). */
@Component
public class EnhancementBatchPhase581Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase581Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(581, 6202, 6212, 1138,
                List.of("E6202", "E6203", "E6204", "E6205", "E6206", "E6207", "E6208", "E6209", "E6210", "E6211", "E6212"));
    }
}
