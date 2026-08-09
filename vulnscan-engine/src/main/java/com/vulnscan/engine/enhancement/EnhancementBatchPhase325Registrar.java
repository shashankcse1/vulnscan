package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 325 (E3386–E3396). */
@Component
public class EnhancementBatchPhase325Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase325Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(325, 3386, 3396, 882,
                List.of("E3386", "E3387", "E3388", "E3389", "E3390", "E3391", "E3392", "E3393", "E3394", "E3395", "E3396"));
    }
}
