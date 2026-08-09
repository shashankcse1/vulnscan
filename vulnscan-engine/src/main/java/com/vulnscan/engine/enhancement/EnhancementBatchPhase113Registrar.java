package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 113 (E1089–E1099). */
@Component
public class EnhancementBatchPhase113Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase113Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(113, 1089, 1099, 644,
                List.of("E1089", "E1090", "E1091", "E1092", "E1093", "E1094", "E1095", "E1096", "E1097", "E1098", "E1099"));
    }
}
