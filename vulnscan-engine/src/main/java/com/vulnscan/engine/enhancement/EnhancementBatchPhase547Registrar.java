package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 547 (E5828–E5838). */
@Component
public class EnhancementBatchPhase547Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase547Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(547, 5828, 5838, 1104,
                List.of("E5828", "E5829", "E5830", "E5831", "E5832", "E5833", "E5834", "E5835", "E5836", "E5837", "E5838"));
    }
}
