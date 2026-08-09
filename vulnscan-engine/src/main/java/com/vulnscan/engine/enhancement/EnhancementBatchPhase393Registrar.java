package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 393 (E4134–E4144). */
@Component
public class EnhancementBatchPhase393Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase393Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(393, 4134, 4144, 950,
                List.of("E4134", "E4135", "E4136", "E4137", "E4138", "E4139", "E4140", "E4141", "E4142", "E4143", "E4144"));
    }
}
