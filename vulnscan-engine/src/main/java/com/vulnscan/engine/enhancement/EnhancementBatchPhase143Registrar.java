package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 143 (E1419–E1429). */
@Component
public class EnhancementBatchPhase143Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase143Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(143, 1419, 1429, 674,
                List.of("E1419", "E1420", "E1421", "E1422", "E1423", "E1424", "E1425", "E1426", "E1427", "E1428", "E1429"));
    }
}
