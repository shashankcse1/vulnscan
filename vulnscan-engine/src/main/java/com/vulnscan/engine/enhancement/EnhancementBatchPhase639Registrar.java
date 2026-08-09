package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 639 (E6840–E6850). */
@Component
public class EnhancementBatchPhase639Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase639Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(639, 6840, 6850, 1196,
                List.of("E6840", "E6841", "E6842", "E6843", "E6844", "E6845", "E6846", "E6847", "E6848", "E6849", "E6850"));
    }
}
