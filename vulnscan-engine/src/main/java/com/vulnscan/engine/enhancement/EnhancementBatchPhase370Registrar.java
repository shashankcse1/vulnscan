package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 370 (E3881–E3891). */
@Component
public class EnhancementBatchPhase370Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase370Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(370, 3881, 3891, 927,
                List.of("E3881", "E3882", "E3883", "E3884", "E3885", "E3886", "E3887", "E3888", "E3889", "E3890", "E3891"));
    }
}
