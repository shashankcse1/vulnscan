package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 676 (E7247–E7257). */
@Component
public class EnhancementBatchPhase676Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase676Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(676, 7247, 7257, 1233,
                List.of("E7247", "E7248", "E7249", "E7250", "E7251", "E7252", "E7253", "E7254", "E7255", "E7256", "E7257"));
    }
}
