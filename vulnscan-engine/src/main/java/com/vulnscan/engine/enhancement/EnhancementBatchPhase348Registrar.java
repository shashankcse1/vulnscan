package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 348 (E3639–E3649). */
@Component
public class EnhancementBatchPhase348Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase348Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(348, 3639, 3649, 905,
                List.of("E3639", "E3640", "E3641", "E3642", "E3643", "E3644", "E3645", "E3646", "E3647", "E3648", "E3649"));
    }
}
