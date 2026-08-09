package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 399 (E4200–E4210). */
@Component
public class EnhancementBatchPhase399Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase399Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(399, 4200, 4210, 956,
                List.of("E4200", "E4201", "E4202", "E4203", "E4204", "E4205", "E4206", "E4207", "E4208", "E4209", "E4210"));
    }
}
