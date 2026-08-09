package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 423 (E4464–E4474). */
@Component
public class EnhancementBatchPhase423Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase423Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(423, 4464, 4474, 980,
                List.of("E4464", "E4465", "E4466", "E4467", "E4468", "E4469", "E4470", "E4471", "E4472", "E4473", "E4474"));
    }
}
