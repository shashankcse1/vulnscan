package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 375 (E3936–E3946). */
@Component
public class EnhancementBatchPhase375Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase375Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(375, 3936, 3946, 932,
                List.of("E3936", "E3937", "E3938", "E3939", "E3940", "E3941", "E3942", "E3943", "E3944", "E3945", "E3946"));
    }
}
