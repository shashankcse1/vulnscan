package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 214 (E2188–E2198). */
@Component
public class EnhancementBatchPhase214Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase214Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(214, 2188, 2198, 758,
                List.of("E2188", "E2189", "E2190", "E2191", "E2192", "E2193", "E2194", "E2195", "E2196", "E2197", "E2198"));
    }
}
