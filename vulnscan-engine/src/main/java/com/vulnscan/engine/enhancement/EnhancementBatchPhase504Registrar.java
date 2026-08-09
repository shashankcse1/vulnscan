package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 504 (E5355–E5365). */
@Component
public class EnhancementBatchPhase504Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase504Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(504, 5355, 5365, 1061,
                List.of("E5355", "E5356", "E5357", "E5358", "E5359", "E5360", "E5361", "E5362", "E5363", "E5364", "E5365"));
    }
}
