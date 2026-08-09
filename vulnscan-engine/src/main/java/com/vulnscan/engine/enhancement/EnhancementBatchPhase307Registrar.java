package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 307 (E3188–E3198). */
@Component
public class EnhancementBatchPhase307Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase307Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(307, 3188, 3198, 864,
                List.of("E3188", "E3189", "E3190", "E3191", "E3192", "E3193", "E3194", "E3195", "E3196", "E3197", "E3198"));
    }
}
