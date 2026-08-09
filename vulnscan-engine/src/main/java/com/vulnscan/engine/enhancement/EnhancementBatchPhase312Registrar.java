package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 312 (E3243–E3253). */
@Component
public class EnhancementBatchPhase312Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase312Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(312, 3243, 3253, 869,
                List.of("E3243", "E3244", "E3245", "E3246", "E3247", "E3248", "E3249", "E3250", "E3251", "E3252", "E3253"));
    }
}
