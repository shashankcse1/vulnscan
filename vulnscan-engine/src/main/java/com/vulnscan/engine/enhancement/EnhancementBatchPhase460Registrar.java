package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 460 (E4871–E4881). */
@Component
public class EnhancementBatchPhase460Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase460Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(460, 4871, 4881, 1017,
                List.of("E4871", "E4872", "E4873", "E4874", "E4875", "E4876", "E4877", "E4878", "E4879", "E4880", "E4881"));
    }
}
