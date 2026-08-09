package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 49 (E0401–E0411). */
@Component
public class EnhancementBatchPhase49Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase49Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(49, 401, 411, 567,
                List.of("E0401", "E0402", "E0403", "E0404", "E0405", "E0406", "E0407", "E0408", "E0409", "E0410", "E0411"));
    }
}
