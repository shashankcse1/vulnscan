package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 696 (E7467–E7477). */
@Component
public class EnhancementBatchPhase696Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase696Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(696, 7467, 7477, 1253,
                List.of("E7467", "E7468", "E7469", "E7470", "E7471", "E7472", "E7473", "E7474", "E7475", "E7476", "E7477"));
    }
}
