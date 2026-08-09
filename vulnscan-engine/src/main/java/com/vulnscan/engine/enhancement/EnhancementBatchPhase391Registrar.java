package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 391 (E4112–E4122). */
@Component
public class EnhancementBatchPhase391Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase391Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(391, 4112, 4122, 948,
                List.of("E4112", "E4113", "E4114", "E4115", "E4116", "E4117", "E4118", "E4119", "E4120", "E4121", "E4122"));
    }
}
