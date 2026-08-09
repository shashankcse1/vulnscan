package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 357 (E3738–E3748). */
@Component
public class EnhancementBatchPhase357Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase357Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(357, 3738, 3748, 914,
                List.of("E3738", "E3739", "E3740", "E3741", "E3742", "E3743", "E3744", "E3745", "E3746", "E3747", "E3748"));
    }
}
