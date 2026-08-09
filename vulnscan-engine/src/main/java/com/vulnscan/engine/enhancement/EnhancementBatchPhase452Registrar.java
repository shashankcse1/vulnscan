package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 452 (E4783–E4793). */
@Component
public class EnhancementBatchPhase452Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase452Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(452, 4783, 4793, 1009,
                List.of("E4783", "E4784", "E4785", "E4786", "E4787", "E4788", "E4789", "E4790", "E4791", "E4792", "E4793"));
    }
}
