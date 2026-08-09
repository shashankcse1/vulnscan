package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 352 (E3683–E3693). */
@Component
public class EnhancementBatchPhase352Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase352Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(352, 3683, 3693, 909,
                List.of("E3683", "E3684", "E3685", "E3686", "E3687", "E3688", "E3689", "E3690", "E3691", "E3692", "E3693"));
    }
}
