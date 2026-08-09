package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 344 (E3595–E3605). */
@Component
public class EnhancementBatchPhase344Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase344Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(344, 3595, 3605, 901,
                List.of("E3595", "E3596", "E3597", "E3598", "E3599", "E3600", "E3601", "E3602", "E3603", "E3604", "E3605"));
    }
}
