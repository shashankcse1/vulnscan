package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 476 (E5047–E5057). */
@Component
public class EnhancementBatchPhase476Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase476Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(476, 5047, 5057, 1033,
                List.of("E5047", "E5048", "E5049", "E5050", "E5051", "E5052", "E5053", "E5054", "E5055", "E5056", "E5057"));
    }
}
