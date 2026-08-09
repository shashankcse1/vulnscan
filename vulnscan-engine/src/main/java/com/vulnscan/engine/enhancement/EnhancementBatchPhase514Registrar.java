package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 514 (E5465–E5475). */
@Component
public class EnhancementBatchPhase514Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase514Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(514, 5465, 5475, 1071,
                List.of("E5465", "E5466", "E5467", "E5468", "E5469", "E5470", "E5471", "E5472", "E5473", "E5474", "E5475"));
    }
}
