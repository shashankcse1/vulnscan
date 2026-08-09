package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 252 (E2606–E2616). */
@Component
public class EnhancementBatchPhase252Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase252Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(252, 2606, 2616, 796,
                List.of("E2606", "E2607", "E2608", "E2609", "E2610", "E2611", "E2612", "E2613", "E2614", "E2615", "E2616"));
    }
}
