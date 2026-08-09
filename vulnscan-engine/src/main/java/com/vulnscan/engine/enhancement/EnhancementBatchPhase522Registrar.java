package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 522 (E5553–E5563). */
@Component
public class EnhancementBatchPhase522Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase522Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(522, 5553, 5563, 1079,
                List.of("E5553", "E5554", "E5555", "E5556", "E5557", "E5558", "E5559", "E5560", "E5561", "E5562", "E5563"));
    }
}
