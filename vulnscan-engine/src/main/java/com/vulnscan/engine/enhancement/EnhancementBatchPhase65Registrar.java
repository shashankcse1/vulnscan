package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 65 (E0577–E0587). */
@Component
public class EnhancementBatchPhase65Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase65Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(65, 577, 587, 583,
                List.of("E0577", "E0578", "E0579", "E0580", "E0581", "E0582", "E0583", "E0584", "E0585", "E0586", "E0587"));
    }
}
