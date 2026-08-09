package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 592 (E6323–E6333). */
@Component
public class EnhancementBatchPhase592Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase592Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(592, 6323, 6333, 1149,
                List.of("E6323", "E6324", "E6325", "E6326", "E6327", "E6328", "E6329", "E6330", "E6331", "E6332", "E6333"));
    }
}
