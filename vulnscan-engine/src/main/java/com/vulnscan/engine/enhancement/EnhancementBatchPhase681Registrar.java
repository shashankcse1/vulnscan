package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 681 (E7302–E7312). */
@Component
public class EnhancementBatchPhase681Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase681Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(681, 7302, 7312, 1238,
                List.of("E7302", "E7303", "E7304", "E7305", "E7306", "E7307", "E7308", "E7309", "E7310", "E7311", "E7312"));
    }
}
