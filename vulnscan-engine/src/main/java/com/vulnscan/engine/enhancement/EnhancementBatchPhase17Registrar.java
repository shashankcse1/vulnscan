package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 17 (E0049–E0059). */
@Component
public class EnhancementBatchPhase17Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase17Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(17, 49, 59, 535,
                List.of("E0049", "E0050", "E0051", "E0052", "E0053", "E0054", "E0055", "E0056", "E0057", "E0058", "E0059"));
    }
}
