package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 159 (E1595–E1605). */
@Component
public class EnhancementBatchPhase159Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase159Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(159, 1595, 1605, 690,
                List.of("E1595", "E1596", "E1597", "E1598", "E1599", "E1600", "E1601", "E1602", "E1603", "E1604", "E1605"));
    }
}
