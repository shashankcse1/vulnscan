package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 313 (E3254–E3264). */
@Component
public class EnhancementBatchPhase313Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase313Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(313, 3254, 3264, 870,
                List.of("E3254", "E3255", "E3256", "E3257", "E3258", "E3259", "E3260", "E3261", "E3262", "E3263", "E3264"));
    }
}
