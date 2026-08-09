package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 164 (E1650–E1660). */
@Component
public class EnhancementBatchPhase164Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase164Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(164, 1650, 1660, 695,
                List.of("E1650", "E1651", "E1652", "E1653", "E1654", "E1655", "E1656", "E1657", "E1658", "E1659", "E1660"));
    }
}
