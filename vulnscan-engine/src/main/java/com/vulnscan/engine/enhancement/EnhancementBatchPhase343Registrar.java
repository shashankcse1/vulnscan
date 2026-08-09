package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 343 (E3584–E3594). */
@Component
public class EnhancementBatchPhase343Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase343Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(343, 3584, 3594, 900,
                List.of("E3584", "E3585", "E3586", "E3587", "E3588", "E3589", "E3590", "E3591", "E3592", "E3593", "E3594"));
    }
}
