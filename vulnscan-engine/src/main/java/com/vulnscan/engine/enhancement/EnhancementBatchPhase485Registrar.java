package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 485 (E5146–E5156). */
@Component
public class EnhancementBatchPhase485Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase485Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(485, 5146, 5156, 1042,
                List.of("E5146", "E5147", "E5148", "E5149", "E5150", "E5151", "E5152", "E5153", "E5154", "E5155", "E5156"));
    }
}
