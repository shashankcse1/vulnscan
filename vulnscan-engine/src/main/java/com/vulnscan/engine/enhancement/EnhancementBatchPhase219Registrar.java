package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 219 (E2243–E2253). */
@Component
public class EnhancementBatchPhase219Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase219Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(219, 2243, 2253, 763,
                List.of("E2243", "E2244", "E2245", "E2246", "E2247", "E2248", "E2249", "E2250", "E2251", "E2252", "E2253"));
    }
}
