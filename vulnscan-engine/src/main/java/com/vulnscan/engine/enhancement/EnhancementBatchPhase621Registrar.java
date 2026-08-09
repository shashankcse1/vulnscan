package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 621 (E6642–E6652). */
@Component
public class EnhancementBatchPhase621Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase621Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(621, 6642, 6652, 1178,
                List.of("E6642", "E6643", "E6644", "E6645", "E6646", "E6647", "E6648", "E6649", "E6650", "E6651", "E6652"));
    }
}
