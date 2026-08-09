package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 607 (E6488–E6498). */
@Component
public class EnhancementBatchPhase607Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase607Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(607, 6488, 6498, 1164,
                List.of("E6488", "E6489", "E6490", "E6491", "E6492", "E6493", "E6494", "E6495", "E6496", "E6497", "E6498"));
    }
}
