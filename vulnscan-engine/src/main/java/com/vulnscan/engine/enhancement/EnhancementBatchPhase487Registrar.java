package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 487 (E5168–E5178). */
@Component
public class EnhancementBatchPhase487Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase487Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(487, 5168, 5178, 1044,
                List.of("E5168", "E5169", "E5170", "E5171", "E5172", "E5173", "E5174", "E5175", "E5176", "E5177", "E5178"));
    }
}
