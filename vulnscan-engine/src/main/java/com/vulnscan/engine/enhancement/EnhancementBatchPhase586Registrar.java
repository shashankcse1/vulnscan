package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 586 (E6257–E6267). */
@Component
public class EnhancementBatchPhase586Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase586Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(586, 6257, 6267, 1143,
                List.of("E6257", "E6258", "E6259", "E6260", "E6261", "E6262", "E6263", "E6264", "E6265", "E6266", "E6267"));
    }
}
