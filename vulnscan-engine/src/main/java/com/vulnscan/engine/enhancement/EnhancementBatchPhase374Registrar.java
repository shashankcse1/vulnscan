package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 374 (E3925–E3935). */
@Component
public class EnhancementBatchPhase374Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase374Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(374, 3925, 3935, 931,
                List.of("E3925", "E3926", "E3927", "E3928", "E3929", "E3930", "E3931", "E3932", "E3933", "E3934", "E3935"));
    }
}
