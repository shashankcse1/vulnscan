package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 259 (E2683–E2693). */
@Component
public class EnhancementBatchPhase259Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase259Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(259, 2683, 2693, 803,
                List.of("E2683", "E2684", "E2685", "E2686", "E2687", "E2688", "E2689", "E2690", "E2691", "E2692", "E2693"));
    }
}
