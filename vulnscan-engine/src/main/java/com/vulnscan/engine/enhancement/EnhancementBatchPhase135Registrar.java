package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 135 (E1331–E1341). */
@Component
public class EnhancementBatchPhase135Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase135Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(135, 1331, 1341, 666,
                List.of("E1331", "E1332", "E1333", "E1334", "E1335", "E1336", "E1337", "E1338", "E1339", "E1340", "E1341"));
    }
}
