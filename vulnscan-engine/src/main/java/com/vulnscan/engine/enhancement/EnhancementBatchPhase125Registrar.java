package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 125 (E1221–E1231). */
@Component
public class EnhancementBatchPhase125Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase125Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(125, 1221, 1231, 656,
                List.of("E1221", "E1222", "E1223", "E1224", "E1225", "E1226", "E1227", "E1228", "E1229", "E1230", "E1231"));
    }
}
