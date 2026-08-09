package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 618 (E6609–E6619). */
@Component
public class EnhancementBatchPhase618Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase618Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(618, 6609, 6619, 1175,
                List.of("E6609", "E6610", "E6611", "E6612", "E6613", "E6614", "E6615", "E6616", "E6617", "E6618", "E6619"));
    }
}
