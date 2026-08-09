package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 697 (E7478–E7488). */
@Component
public class EnhancementBatchPhase697Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase697Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(697, 7478, 7488, 1254,
                List.of("E7478", "E7479", "E7480", "E7481", "E7482", "E7483", "E7484", "E7485", "E7486", "E7487", "E7488"));
    }
}
