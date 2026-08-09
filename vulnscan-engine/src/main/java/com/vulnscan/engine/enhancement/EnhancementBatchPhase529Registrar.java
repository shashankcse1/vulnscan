package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 529 (E5630–E5640). */
@Component
public class EnhancementBatchPhase529Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase529Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(529, 5630, 5640, 1086,
                List.of("E5630", "E5631", "E5632", "E5633", "E5634", "E5635", "E5636", "E5637", "E5638", "E5639", "E5640"));
    }
}
