package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 593 (E6334–E6344). */
@Component
public class EnhancementBatchPhase593Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase593Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(593, 6334, 6344, 1150,
                List.of("E6334", "E6335", "E6336", "E6337", "E6338", "E6339", "E6340", "E6341", "E6342", "E6343", "E6344"));
    }
}
