package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 67 (E0599–E0609). */
@Component
public class EnhancementBatchPhase67Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase67Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(67, 599, 609, 585,
                List.of("E0599", "E0600", "E0601", "E0602", "E0603", "E0604", "E0605", "E0606", "E0607", "E0608", "E0609"));
    }
}
