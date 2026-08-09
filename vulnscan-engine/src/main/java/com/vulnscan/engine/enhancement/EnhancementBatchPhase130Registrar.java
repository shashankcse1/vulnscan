package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 130 (E1276–E1286). */
@Component
public class EnhancementBatchPhase130Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase130Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(130, 1276, 1286, 661,
                List.of("E1276", "E1277", "E1278", "E1279", "E1280", "E1281", "E1282", "E1283", "E1284", "E1285", "E1286"));
    }
}
