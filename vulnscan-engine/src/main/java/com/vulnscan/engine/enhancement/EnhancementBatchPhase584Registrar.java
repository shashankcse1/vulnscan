package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 584 (E6235–E6245). */
@Component
public class EnhancementBatchPhase584Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase584Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(584, 6235, 6245, 1141,
                List.of("E6235", "E6236", "E6237", "E6238", "E6239", "E6240", "E6241", "E6242", "E6243", "E6244", "E6245"));
    }
}
