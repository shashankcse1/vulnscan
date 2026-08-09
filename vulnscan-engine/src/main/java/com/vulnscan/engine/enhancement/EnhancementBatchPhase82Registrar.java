package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 82 (E0764–E0774). */
@Component
public class EnhancementBatchPhase82Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase82Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(82, 764, 774, 600,
                List.of("E0764", "E0765", "E0766", "E0767", "E0768", "E0769", "E0770", "E0771", "E0772", "E0773", "E0774"));
    }
}
