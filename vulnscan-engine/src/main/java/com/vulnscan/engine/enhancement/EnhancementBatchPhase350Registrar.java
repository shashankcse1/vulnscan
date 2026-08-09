package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 350 (E3661–E3671). */
@Component
public class EnhancementBatchPhase350Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase350Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(350, 3661, 3671, 907,
                List.of("E3661", "E3662", "E3663", "E3664", "E3665", "E3666", "E3667", "E3668", "E3669", "E3670", "E3671"));
    }
}
