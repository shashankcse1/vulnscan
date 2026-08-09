package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 338 (E3529–E3539). */
@Component
public class EnhancementBatchPhase338Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase338Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(338, 3529, 3539, 895,
                List.of("E3529", "E3530", "E3531", "E3532", "E3533", "E3534", "E3535", "E3536", "E3537", "E3538", "E3539"));
    }
}
