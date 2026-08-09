package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 379 (E3980–E3990). */
@Component
public class EnhancementBatchPhase379Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase379Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(379, 3980, 3990, 936,
                List.of("E3980", "E3981", "E3982", "E3983", "E3984", "E3985", "E3986", "E3987", "E3988", "E3989", "E3990"));
    }
}
