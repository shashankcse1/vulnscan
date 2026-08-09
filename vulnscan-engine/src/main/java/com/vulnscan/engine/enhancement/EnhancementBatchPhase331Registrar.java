package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 331 (E3452–E3462). */
@Component
public class EnhancementBatchPhase331Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase331Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(331, 3452, 3462, 888,
                List.of("E3452", "E3453", "E3454", "E3455", "E3456", "E3457", "E3458", "E3459", "E3460", "E3461", "E3462"));
    }
}
