package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 495 (E5256–E5266). */
@Component
public class EnhancementBatchPhase495Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase495Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(495, 5256, 5266, 1052,
                List.of("E5256", "E5257", "E5258", "E5259", "E5260", "E5261", "E5262", "E5263", "E5264", "E5265", "E5266"));
    }
}
