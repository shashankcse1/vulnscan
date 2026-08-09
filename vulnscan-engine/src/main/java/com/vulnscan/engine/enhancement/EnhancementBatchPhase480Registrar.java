package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 480 (E5091–E5101). */
@Component
public class EnhancementBatchPhase480Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase480Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(480, 5091, 5101, 1037,
                List.of("E5091", "E5092", "E5093", "E5094", "E5095", "E5096", "E5097", "E5098", "E5099", "E5100", "E5101"));
    }
}
