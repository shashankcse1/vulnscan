package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 531 (E5652–E5662). */
@Component
public class EnhancementBatchPhase531Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase531Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(531, 5652, 5662, 1088,
                List.of("E5652", "E5653", "E5654", "E5655", "E5656", "E5657", "E5658", "E5659", "E5660", "E5661", "E5662"));
    }
}
