package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 346 (E3617–E3627). */
@Component
public class EnhancementBatchPhase346Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase346Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(346, 3617, 3627, 903,
                List.of("E3617", "E3618", "E3619", "E3620", "E3621", "E3622", "E3623", "E3624", "E3625", "E3626", "E3627"));
    }
}
