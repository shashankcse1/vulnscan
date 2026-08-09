package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 322 (E3353–E3363). */
@Component
public class EnhancementBatchPhase322Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase322Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(322, 3353, 3363, 879,
                List.of("E3353", "E3354", "E3355", "E3356", "E3357", "E3358", "E3359", "E3360", "E3361", "E3362", "E3363"));
    }
}
