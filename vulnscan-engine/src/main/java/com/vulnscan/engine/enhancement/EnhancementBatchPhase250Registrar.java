package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 250 (E2584–E2594). */
@Component
public class EnhancementBatchPhase250Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase250Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(250, 2584, 2594, 794,
                List.of("E2584", "E2585", "E2586", "E2587", "E2588", "E2589", "E2590", "E2591", "E2592", "E2593", "E2594"));
    }
}
