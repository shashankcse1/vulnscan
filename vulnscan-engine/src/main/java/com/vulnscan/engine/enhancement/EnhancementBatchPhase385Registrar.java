package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 385 (E4046–E4056). */
@Component
public class EnhancementBatchPhase385Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase385Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(385, 4046, 4056, 942,
                List.of("E4046", "E4047", "E4048", "E4049", "E4050", "E4051", "E4052", "E4053", "E4054", "E4055", "E4056"));
    }
}
