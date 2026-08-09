package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 431 (E4552–E4562). */
@Component
public class EnhancementBatchPhase431Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase431Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(431, 4552, 4562, 988,
                List.of("E4552", "E4553", "E4554", "E4555", "E4556", "E4557", "E4558", "E4559", "E4560", "E4561", "E4562"));
    }
}
