package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 395 (E4156–E4166). */
@Component
public class EnhancementBatchPhase395Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase395Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(395, 4156, 4166, 952,
                List.of("E4156", "E4157", "E4158", "E4159", "E4160", "E4161", "E4162", "E4163", "E4164", "E4165", "E4166"));
    }
}
