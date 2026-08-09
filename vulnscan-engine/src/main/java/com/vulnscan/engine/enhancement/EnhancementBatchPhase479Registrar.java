package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 479 (E5080–E5090). */
@Component
public class EnhancementBatchPhase479Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase479Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(479, 5080, 5090, 1036,
                List.of("E5080", "E5081", "E5082", "E5083", "E5084", "E5085", "E5086", "E5087", "E5088", "E5089", "E5090"));
    }
}
