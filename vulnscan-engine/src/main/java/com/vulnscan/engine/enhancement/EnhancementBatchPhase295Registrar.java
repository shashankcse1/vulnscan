package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 295 (E3056–E3066). */
@Component
public class EnhancementBatchPhase295Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase295Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(295, 3056, 3066, 852,
                List.of("E3056", "E3057", "E3058", "E3059", "E3060", "E3061", "E3062", "E3063", "E3064", "E3065", "E3066"));
    }
}
