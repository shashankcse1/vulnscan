package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 703 (E7544–E7554). */
@Component
public class EnhancementBatchPhase703Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase703Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(703, 7544, 7554, 1260,
                List.of("E7544", "E7545", "E7546", "E7547", "E7548", "E7549", "E7550", "E7551", "E7552", "E7553", "E7554"));
    }
}
