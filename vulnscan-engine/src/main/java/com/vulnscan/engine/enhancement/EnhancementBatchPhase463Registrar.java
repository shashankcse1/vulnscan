package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 463 (E4904–E4914). */
@Component
public class EnhancementBatchPhase463Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase463Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(463, 4904, 4914, 1020,
                List.of("E4904", "E4905", "E4906", "E4907", "E4908", "E4909", "E4910", "E4911", "E4912", "E4913", "E4914"));
    }
}
