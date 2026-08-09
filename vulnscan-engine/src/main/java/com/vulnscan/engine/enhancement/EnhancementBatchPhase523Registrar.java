package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 523 (E5564–E5574). */
@Component
public class EnhancementBatchPhase523Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase523Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(523, 5564, 5574, 1080,
                List.of("E5564", "E5565", "E5566", "E5567", "E5568", "E5569", "E5570", "E5571", "E5572", "E5573", "E5574"));
    }
}
