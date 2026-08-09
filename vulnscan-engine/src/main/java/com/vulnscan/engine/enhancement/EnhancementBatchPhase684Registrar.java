package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 684 (E7335–E7345). */
@Component
public class EnhancementBatchPhase684Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase684Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(684, 7335, 7345, 1241,
                List.of("E7335", "E7336", "E7337", "E7338", "E7339", "E7340", "E7341", "E7342", "E7343", "E7344", "E7345"));
    }
}
