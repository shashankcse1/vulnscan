package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 302 (E3133–E3143). */
@Component
public class EnhancementBatchPhase302Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase302Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(302, 3133, 3143, 859,
                List.of("E3133", "E3134", "E3135", "E3136", "E3137", "E3138", "E3139", "E3140", "E3141", "E3142", "E3143"));
    }
}
