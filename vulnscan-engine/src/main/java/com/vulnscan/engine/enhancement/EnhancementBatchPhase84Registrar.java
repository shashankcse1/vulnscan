package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 84 (E0786–E0796). */
@Component
public class EnhancementBatchPhase84Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase84Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(84, 786, 796, 602,
                List.of("E0786", "E0787", "E0788", "E0789", "E0790", "E0791", "E0792", "E0793", "E0794", "E0795", "E0796"));
    }
}
