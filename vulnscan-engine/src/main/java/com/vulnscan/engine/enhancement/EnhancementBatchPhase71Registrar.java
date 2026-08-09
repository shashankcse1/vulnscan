package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 71 (E0643–E0653). */
@Component
public class EnhancementBatchPhase71Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase71Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(71, 643, 653, 589,
                List.of("E0643", "E0644", "E0645", "E0646", "E0647", "E0648", "E0649", "E0650", "E0651", "E0652", "E0653"));
    }
}
