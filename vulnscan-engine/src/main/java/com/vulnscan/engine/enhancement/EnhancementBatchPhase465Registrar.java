package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 465 (E4926–E4936). */
@Component
public class EnhancementBatchPhase465Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase465Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(465, 4926, 4936, 1022,
                List.of("E4926", "E4927", "E4928", "E4929", "E4930", "E4931", "E4932", "E4933", "E4934", "E4935", "E4936"));
    }
}
