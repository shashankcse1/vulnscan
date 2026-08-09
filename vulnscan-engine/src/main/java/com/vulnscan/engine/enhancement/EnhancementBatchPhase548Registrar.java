package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 548 (E5839–E5849). */
@Component
public class EnhancementBatchPhase548Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase548Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(548, 5839, 5849, 1105,
                List.of("E5839", "E5840", "E5841", "E5842", "E5843", "E5844", "E5845", "E5846", "E5847", "E5848", "E5849"));
    }
}
