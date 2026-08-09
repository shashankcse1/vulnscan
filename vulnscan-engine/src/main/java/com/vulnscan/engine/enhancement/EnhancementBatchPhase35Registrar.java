package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 35 (E0247–E0257). */
@Component
public class EnhancementBatchPhase35Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase35Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(35, 247, 257, 553,
                List.of("E0247", "E0248", "E0249", "E0250", "E0251", "E0252", "E0253", "E0254", "E0255", "E0256", "E0257"));
    }
}
