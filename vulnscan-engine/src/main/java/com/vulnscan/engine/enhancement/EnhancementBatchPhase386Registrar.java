package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 386 (E4057–E4067). */
@Component
public class EnhancementBatchPhase386Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase386Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(386, 4057, 4067, 943,
                List.of("E4057", "E4058", "E4059", "E4060", "E4061", "E4062", "E4063", "E4064", "E4065", "E4066", "E4067"));
    }
}
