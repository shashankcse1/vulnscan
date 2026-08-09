package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 612 (E6543–E6553). */
@Component
public class EnhancementBatchPhase612Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase612Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(612, 6543, 6553, 1169,
                List.of("E6543", "E6544", "E6545", "E6546", "E6547", "E6548", "E6549", "E6550", "E6551", "E6552", "E6553"));
    }
}
