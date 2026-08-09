package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 75 (E0687–E0697). */
@Component
public class EnhancementBatchPhase75Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase75Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(75, 687, 697, 593,
                List.of("E0687", "E0688", "E0689", "E0690", "E0691", "E0692", "E0693", "E0694", "E0695", "E0696", "E0697"));
    }
}
