package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 735 (E7896–E7906). */
@Component
public class EnhancementBatchPhase735Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase735Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(735, 7896, 7906, 1292,
                List.of("E7896", "E7897", "E7898", "E7899", "E7900", "E7901", "E7902", "E7903", "E7904", "E7905", "E7906"));
    }
}
