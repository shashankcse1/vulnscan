package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 239 (E2463–E2473). */
@Component
public class EnhancementBatchPhase239Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase239Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(239, 2463, 2473, 783,
                List.of("E2463", "E2464", "E2465", "E2466", "E2467", "E2468", "E2469", "E2470", "E2471", "E2472", "E2473"));
    }
}
