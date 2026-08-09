package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 717 (E7698–E7708). */
@Component
public class EnhancementBatchPhase717Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase717Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(717, 7698, 7708, 1274,
                List.of("E7698", "E7699", "E7700", "E7701", "E7702", "E7703", "E7704", "E7705", "E7706", "E7707", "E7708"));
    }
}
