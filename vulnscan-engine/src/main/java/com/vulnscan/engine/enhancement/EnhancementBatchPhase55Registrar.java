package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 55 (E0467–E0477). */
@Component
public class EnhancementBatchPhase55Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase55Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(55, 467, 477, 573,
                List.of("E0467", "E0468", "E0469", "E0470", "E0471", "E0472", "E0473", "E0474", "E0475", "E0476", "E0477"));
    }
}
