package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 458 (E4849–E4859). */
@Component
public class EnhancementBatchPhase458Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase458Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(458, 4849, 4859, 1015,
                List.of("E4849", "E4850", "E4851", "E4852", "E4853", "E4854", "E4855", "E4856", "E4857", "E4858", "E4859"));
    }
}
