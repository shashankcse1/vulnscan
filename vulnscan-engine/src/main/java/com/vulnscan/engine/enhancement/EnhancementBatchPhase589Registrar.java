package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 589 (E6290–E6300). */
@Component
public class EnhancementBatchPhase589Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase589Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(589, 6290, 6300, 1146,
                List.of("E6290", "E6291", "E6292", "E6293", "E6294", "E6295", "E6296", "E6297", "E6298", "E6299", "E6300"));
    }
}
