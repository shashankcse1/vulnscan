package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 163 (E1639–E1649). */
@Component
public class EnhancementBatchPhase163Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase163Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(163, 1639, 1649, 694,
                List.of("E1639", "E1640", "E1641", "E1642", "E1643", "E1644", "E1645", "E1646", "E1647", "E1648", "E1649"));
    }
}
