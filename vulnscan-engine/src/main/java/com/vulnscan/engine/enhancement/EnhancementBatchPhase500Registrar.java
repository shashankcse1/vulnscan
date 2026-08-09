package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 500 (E5311–E5321). */
@Component
public class EnhancementBatchPhase500Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase500Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(500, 5311, 5321, 1057,
                List.of("E5311", "E5312", "E5313", "E5314", "E5315", "E5316", "E5317", "E5318", "E5319", "E5320", "E5321"));
    }
}
