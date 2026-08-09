package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 359 (E3760–E3770). */
@Component
public class EnhancementBatchPhase359Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase359Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(359, 3760, 3770, 916,
                List.of("E3760", "E3761", "E3762", "E3763", "E3764", "E3765", "E3766", "E3767", "E3768", "E3769", "E3770"));
    }
}
