package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 484 (E5135–E5145). */
@Component
public class EnhancementBatchPhase484Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase484Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(484, 5135, 5145, 1041,
                List.of("E5135", "E5136", "E5137", "E5138", "E5139", "E5140", "E5141", "E5142", "E5143", "E5144", "E5145"));
    }
}
