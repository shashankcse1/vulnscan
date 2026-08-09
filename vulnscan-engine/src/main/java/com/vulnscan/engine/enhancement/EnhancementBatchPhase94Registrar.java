package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 94 (E0896–E0906). */
@Component
public class EnhancementBatchPhase94Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase94Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(94, 896, 906, 612,
                List.of("E0896", "E0897", "E0898", "E0899", "E0900", "E0901", "E0902", "E0903", "E0904", "E0905", "E0906"));
    }
}
