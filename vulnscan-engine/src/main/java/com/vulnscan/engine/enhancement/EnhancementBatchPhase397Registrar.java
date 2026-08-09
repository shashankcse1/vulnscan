package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 397 (E4178–E4188). */
@Component
public class EnhancementBatchPhase397Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase397Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(397, 4178, 4188, 954,
                List.of("E4178", "E4179", "E4180", "E4181", "E4182", "E4183", "E4184", "E4185", "E4186", "E4187", "E4188"));
    }
}
