package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 129 (E1265–E1275). */
@Component
public class EnhancementBatchPhase129Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase129Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(129, 1265, 1275, 660,
                List.of("E1265", "E1266", "E1267", "E1268", "E1269", "E1270", "E1271", "E1272", "E1273", "E1274", "E1275"));
    }
}
