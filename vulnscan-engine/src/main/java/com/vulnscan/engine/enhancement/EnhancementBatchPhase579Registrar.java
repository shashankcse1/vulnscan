package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 579 (E6180–E6190). */
@Component
public class EnhancementBatchPhase579Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase579Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(579, 6180, 6190, 1136,
                List.of("E6180", "E6181", "E6182", "E6183", "E6184", "E6185", "E6186", "E6187", "E6188", "E6189", "E6190"));
    }
}
