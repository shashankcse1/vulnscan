package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 202 (E2056–E2066). */
@Component
public class EnhancementBatchPhase202Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase202Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(202, 2056, 2066, 746,
                List.of("E2056", "E2057", "E2058", "E2059", "E2060", "E2061", "E2062", "E2063", "E2064", "E2065", "E2066"));
    }
}
