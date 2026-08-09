package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 136 (E1342–E1352). */
@Component
public class EnhancementBatchPhase136Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase136Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(136, 1342, 1352, 667,
                List.of("E1342", "E1343", "E1344", "E1345", "E1346", "E1347", "E1348", "E1349", "E1350", "E1351", "E1352"));
    }
}
