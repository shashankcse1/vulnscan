package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 227 (E2331–E2341). */
@Component
public class EnhancementBatchPhase227Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase227Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(227, 2331, 2341, 771,
                List.of("E2331", "E2332", "E2333", "E2334", "E2335", "E2336", "E2337", "E2338", "E2339", "E2340", "E2341"));
    }
}
