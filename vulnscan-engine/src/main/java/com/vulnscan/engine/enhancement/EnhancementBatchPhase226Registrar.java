package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 226 (E2320–E2330). */
@Component
public class EnhancementBatchPhase226Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase226Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(226, 2320, 2330, 770,
                List.of("E2320", "E2321", "E2322", "E2323", "E2324", "E2325", "E2326", "E2327", "E2328", "E2329", "E2330"));
    }
}
