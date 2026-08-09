package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 520 (E5531–E5541). */
@Component
public class EnhancementBatchPhase520Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase520Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(520, 5531, 5541, 1077,
                List.of("E5531", "E5532", "E5533", "E5534", "E5535", "E5536", "E5537", "E5538", "E5539", "E5540", "E5541"));
    }
}
