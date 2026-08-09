package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 351 (E3672–E3682). */
@Component
public class EnhancementBatchPhase351Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase351Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(351, 3672, 3682, 908,
                List.of("E3672", "E3673", "E3674", "E3675", "E3676", "E3677", "E3678", "E3679", "E3680", "E3681", "E3682"));
    }
}
