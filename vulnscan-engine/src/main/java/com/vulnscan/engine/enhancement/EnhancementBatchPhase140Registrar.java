package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 140 (E1386–E1396). */
@Component
public class EnhancementBatchPhase140Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase140Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(140, 1386, 1396, 671,
                List.of("E1386", "E1387", "E1388", "E1389", "E1390", "E1391", "E1392", "E1393", "E1394", "E1395", "E1396"));
    }
}
