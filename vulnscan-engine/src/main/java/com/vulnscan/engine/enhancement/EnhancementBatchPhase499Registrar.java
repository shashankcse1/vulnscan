package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 499 (E5300–E5310). */
@Component
public class EnhancementBatchPhase499Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase499Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(499, 5300, 5310, 1056,
                List.of("E5300", "E5301", "E5302", "E5303", "E5304", "E5305", "E5306", "E5307", "E5308", "E5309", "E5310"));
    }
}
