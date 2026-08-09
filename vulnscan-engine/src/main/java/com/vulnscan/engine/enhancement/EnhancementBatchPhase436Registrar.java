package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 436 (E4607–E4617). */
@Component
public class EnhancementBatchPhase436Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase436Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(436, 4607, 4617, 993,
                List.of("E4607", "E4608", "E4609", "E4610", "E4611", "E4612", "E4613", "E4614", "E4615", "E4616", "E4617"));
    }
}
