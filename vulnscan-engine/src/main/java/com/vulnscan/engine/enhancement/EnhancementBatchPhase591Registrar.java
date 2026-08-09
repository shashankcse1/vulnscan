package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 591 (E6312–E6322). */
@Component
public class EnhancementBatchPhase591Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase591Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(591, 6312, 6322, 1148,
                List.of("E6312", "E6313", "E6314", "E6315", "E6316", "E6317", "E6318", "E6319", "E6320", "E6321", "E6322"));
    }
}
