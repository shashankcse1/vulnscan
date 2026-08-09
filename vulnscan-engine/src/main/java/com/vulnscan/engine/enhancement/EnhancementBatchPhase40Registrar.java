package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 40 (E0302–E0312). */
@Component
public class EnhancementBatchPhase40Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase40Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(40, 302, 312, 558,
                List.of("E0302", "E0303", "E0304", "E0305", "E0306", "E0307", "E0308", "E0309", "E0310", "E0311", "E0312"));
    }
}
