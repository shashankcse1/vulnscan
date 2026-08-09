package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 392 (E4123–E4133). */
@Component
public class EnhancementBatchPhase392Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase392Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(392, 4123, 4133, 949,
                List.of("E4123", "E4124", "E4125", "E4126", "E4127", "E4128", "E4129", "E4130", "E4131", "E4132", "E4133"));
    }
}
