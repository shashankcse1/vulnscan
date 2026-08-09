package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 396 (E4167–E4177). */
@Component
public class EnhancementBatchPhase396Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase396Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(396, 4167, 4177, 953,
                List.of("E4167", "E4168", "E4169", "E4170", "E4171", "E4172", "E4173", "E4174", "E4175", "E4176", "E4177"));
    }
}
