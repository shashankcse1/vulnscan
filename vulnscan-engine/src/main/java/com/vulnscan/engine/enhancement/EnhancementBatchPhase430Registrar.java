package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 430 (E4541–E4551). */
@Component
public class EnhancementBatchPhase430Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase430Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(430, 4541, 4551, 987,
                List.of("E4541", "E4542", "E4543", "E4544", "E4545", "E4546", "E4547", "E4548", "E4549", "E4550", "E4551"));
    }
}
