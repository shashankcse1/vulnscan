package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 562 (E5993–E6003). */
@Component
public class EnhancementBatchPhase562Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase562Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(562, 5993, 6003, 1119,
                List.of("E5993", "E5994", "E5995", "E5996", "E5997", "E5998", "E5999", "E6000", "E6001", "E6002", "E6003"));
    }
}
