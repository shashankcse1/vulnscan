package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 629 (E6730–E6740). */
@Component
public class EnhancementBatchPhase629Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase629Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(629, 6730, 6740, 1186,
                List.of("E6730", "E6731", "E6732", "E6733", "E6734", "E6735", "E6736", "E6737", "E6738", "E6739", "E6740"));
    }
}
