package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 221 (E2265–E2275). */
@Component
public class EnhancementBatchPhase221Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase221Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(221, 2265, 2275, 765,
                List.of("E2265", "E2266", "E2267", "E2268", "E2269", "E2270", "E2271", "E2272", "E2273", "E2274", "E2275"));
    }
}
