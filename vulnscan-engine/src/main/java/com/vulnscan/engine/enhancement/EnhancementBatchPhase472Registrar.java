package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 472 (E5003–E5013). */
@Component
public class EnhancementBatchPhase472Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase472Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(472, 5003, 5013, 1029,
                List.of("E5003", "E5004", "E5005", "E5006", "E5007", "E5008", "E5009", "E5010", "E5011", "E5012", "E5013"));
    }
}
