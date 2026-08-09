package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 345 (E3606–E3616). */
@Component
public class EnhancementBatchPhase345Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase345Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(345, 3606, 3616, 902,
                List.of("E3606", "E3607", "E3608", "E3609", "E3610", "E3611", "E3612", "E3613", "E3614", "E3615", "E3616"));
    }
}
