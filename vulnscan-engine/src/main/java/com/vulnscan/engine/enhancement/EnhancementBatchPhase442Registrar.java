package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 442 (E4673–E4683). */
@Component
public class EnhancementBatchPhase442Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase442Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(442, 4673, 4683, 999,
                List.of("E4673", "E4674", "E4675", "E4676", "E4677", "E4678", "E4679", "E4680", "E4681", "E4682", "E4683"));
    }
}
