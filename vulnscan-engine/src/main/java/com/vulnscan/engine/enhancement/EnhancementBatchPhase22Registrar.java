package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 22 (E0104–E0114). */
@Component
public class EnhancementBatchPhase22Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase22Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(22, 104, 114, 540,
                List.of("E0104", "E0105", "E0106", "E0107", "E0108", "E0109", "E0110", "E0111", "E0112", "E0113", "E0114"));
    }
}
