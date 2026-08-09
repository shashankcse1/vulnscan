package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 645 (E6906–E6916). */
@Component
public class EnhancementBatchPhase645Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase645Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(645, 6906, 6916, 1202,
                List.of("E6906", "E6907", "E6908", "E6909", "E6910", "E6911", "E6912", "E6913", "E6914", "E6915", "E6916"));
    }
}
