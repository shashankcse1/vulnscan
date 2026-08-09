package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 543 (E5784–E5794). */
@Component
public class EnhancementBatchPhase543Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase543Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(543, 5784, 5794, 1100,
                List.of("E5784", "E5785", "E5786", "E5787", "E5788", "E5789", "E5790", "E5791", "E5792", "E5793", "E5794"));
    }
}
