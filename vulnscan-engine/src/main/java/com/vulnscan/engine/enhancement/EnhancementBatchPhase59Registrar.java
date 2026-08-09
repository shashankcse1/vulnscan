package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 59 (E0511–E0521). */
@Component
public class EnhancementBatchPhase59Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase59Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(59, 511, 521, 577,
                List.of("E0511", "E0512", "E0513", "E0514", "E0515", "E0516", "E0517", "E0518", "E0519", "E0520", "E0521"));
    }
}
