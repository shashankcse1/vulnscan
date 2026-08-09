package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 450 (E4761–E4771). */
@Component
public class EnhancementBatchPhase450Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase450Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(450, 4761, 4771, 1007,
                List.of("E4761", "E4762", "E4763", "E4764", "E4765", "E4766", "E4767", "E4768", "E4769", "E4770", "E4771"));
    }
}
