package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 714 (E7665–E7675). */
@Component
public class EnhancementBatchPhase714Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase714Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(714, 7665, 7675, 1271,
                List.of("E7665", "E7666", "E7667", "E7668", "E7669", "E7670", "E7671", "E7672", "E7673", "E7674", "E7675"));
    }
}
