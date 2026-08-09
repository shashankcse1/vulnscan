package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 62 (E0544–E0554). */
@Component
public class EnhancementBatchPhase62Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase62Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(62, 544, 554, 580,
                List.of("E0544", "E0545", "E0546", "E0547", "E0548", "E0549", "E0550", "E0551", "E0552", "E0553", "E0554"));
    }
}
