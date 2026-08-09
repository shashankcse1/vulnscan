package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 690 (E7401–E7411). */
@Component
public class EnhancementBatchPhase690Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase690Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(690, 7401, 7411, 1247,
                List.of("E7401", "E7402", "E7403", "E7404", "E7405", "E7406", "E7407", "E7408", "E7409", "E7410", "E7411"));
    }
}
