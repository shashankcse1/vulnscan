package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 46 (E0368–E0378). */
@Component
public class EnhancementBatchPhase46Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase46Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(46, 368, 378, 564,
                List.of("E0368", "E0369", "E0370", "E0371", "E0372", "E0373", "E0374", "E0375", "E0376", "E0377", "E0378"));
    }
}
