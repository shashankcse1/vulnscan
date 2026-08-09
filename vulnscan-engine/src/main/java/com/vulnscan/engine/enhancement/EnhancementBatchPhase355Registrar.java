package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 355 (E3716–E3726). */
@Component
public class EnhancementBatchPhase355Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase355Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(355, 3716, 3726, 912,
                List.of("E3716", "E3717", "E3718", "E3719", "E3720", "E3721", "E3722", "E3723", "E3724", "E3725", "E3726"));
    }
}
