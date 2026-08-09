package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 161 (E1617–E1627). */
@Component
public class EnhancementBatchPhase161Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase161Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(161, 1617, 1627, 692,
                List.of("E1617", "E1618", "E1619", "E1620", "E1621", "E1622", "E1623", "E1624", "E1625", "E1626", "E1627"));
    }
}
