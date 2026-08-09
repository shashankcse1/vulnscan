package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 152 (E1518–E1528). */
@Component
public class EnhancementBatchPhase152Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase152Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(152, 1518, 1528, 683,
                List.of("E1518", "E1519", "E1520", "E1521", "E1522", "E1523", "E1524", "E1525", "E1526", "E1527", "E1528"));
    }
}
