package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 165 (E1661–E1671). */
@Component
public class EnhancementBatchPhase165Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase165Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(165, 1661, 1671, 696,
                List.of("E1661", "E1662", "E1663", "E1664", "E1665", "E1666", "E1667", "E1668", "E1669", "E1670", "E1671"));
    }
}
