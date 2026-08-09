package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 722 (E7753–E7763). */
@Component
public class EnhancementBatchPhase722Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase722Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(722, 7753, 7763, 1279,
                List.of("E7753", "E7754", "E7755", "E7756", "E7757", "E7758", "E7759", "E7760", "E7761", "E7762", "E7763"));
    }
}
