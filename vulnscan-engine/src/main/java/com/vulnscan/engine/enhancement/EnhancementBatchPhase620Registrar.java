package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 620 (E6631–E6641). */
@Component
public class EnhancementBatchPhase620Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase620Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(620, 6631, 6641, 1177,
                List.of("E6631", "E6632", "E6633", "E6634", "E6635", "E6636", "E6637", "E6638", "E6639", "E6640", "E6641"));
    }
}
