package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 506 (E5377–E5387). */
@Component
public class EnhancementBatchPhase506Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase506Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(506, 5377, 5387, 1063,
                List.of("E5377", "E5378", "E5379", "E5380", "E5381", "E5382", "E5383", "E5384", "E5385", "E5386", "E5387"));
    }
}
