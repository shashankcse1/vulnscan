package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 409 (E4310–E4320). */
@Component
public class EnhancementBatchPhase409Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase409Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(409, 4310, 4320, 966,
                List.of("E4310", "E4311", "E4312", "E4313", "E4314", "E4315", "E4316", "E4317", "E4318", "E4319", "E4320"));
    }
}
