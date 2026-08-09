package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 709 (E7610–E7620). */
@Component
public class EnhancementBatchPhase709Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase709Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(709, 7610, 7620, 1266,
                List.of("E7610", "E7611", "E7612", "E7613", "E7614", "E7615", "E7616", "E7617", "E7618", "E7619", "E7620"));
    }
}
