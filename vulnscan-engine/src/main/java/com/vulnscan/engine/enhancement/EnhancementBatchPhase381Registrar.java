package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 381 (E4002–E4012). */
@Component
public class EnhancementBatchPhase381Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase381Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(381, 4002, 4012, 938,
                List.of("E4002", "E4003", "E4004", "E4005", "E4006", "E4007", "E4008", "E4009", "E4010", "E4011", "E4012"));
    }
}
