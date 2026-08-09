package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 555 (E5916–E5926). */
@Component
public class EnhancementBatchPhase555Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase555Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(555, 5916, 5926, 1112,
                List.of("E5916", "E5917", "E5918", "E5919", "E5920", "E5921", "E5922", "E5923", "E5924", "E5925", "E5926"));
    }
}
