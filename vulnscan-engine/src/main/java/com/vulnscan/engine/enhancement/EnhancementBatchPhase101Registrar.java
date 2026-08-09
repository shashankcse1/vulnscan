package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 101 (E0973–E0983). */
@Component
public class EnhancementBatchPhase101Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase101Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(101, 973, 983, 619,
                List.of("E0973", "E0974", "E0975", "E0976", "E0977", "E0978", "E0979", "E0980", "E0981", "E0982", "E0983"));
    }
}
