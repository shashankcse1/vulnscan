package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 100 (E0962–E0972). */
@Component
public class EnhancementBatchPhase100Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase100Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(100, 962, 972, 618,
                List.of("E0962", "E0963", "E0964", "E0965", "E0966", "E0967", "E0968", "E0969", "E0970", "E0971", "E0972"));
    }
}
