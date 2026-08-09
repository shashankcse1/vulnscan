package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 372 (E3903–E3913). */
@Component
public class EnhancementBatchPhase372Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase372Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(372, 3903, 3913, 929,
                List.of("E3903", "E3904", "E3905", "E3906", "E3907", "E3908", "E3909", "E3910", "E3911", "E3912", "E3913"));
    }
}
