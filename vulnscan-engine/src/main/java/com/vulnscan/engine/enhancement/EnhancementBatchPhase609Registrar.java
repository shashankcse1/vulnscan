package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 609 (E6510–E6520). */
@Component
public class EnhancementBatchPhase609Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase609Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(609, 6510, 6520, 1166,
                List.of("E6510", "E6511", "E6512", "E6513", "E6514", "E6515", "E6516", "E6517", "E6518", "E6519", "E6520"));
    }
}
