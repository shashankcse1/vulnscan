package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 727 (E7808–E7818). */
@Component
public class EnhancementBatchPhase727Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase727Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(727, 7808, 7818, 1284,
                List.of("E7808", "E7809", "E7810", "E7811", "E7812", "E7813", "E7814", "E7815", "E7816", "E7817", "E7818"));
    }
}
