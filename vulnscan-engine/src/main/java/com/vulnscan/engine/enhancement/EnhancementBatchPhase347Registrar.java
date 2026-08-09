package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 347 (E3628–E3638). */
@Component
public class EnhancementBatchPhase347Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase347Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(347, 3628, 3638, 904,
                List.of("E3628", "E3629", "E3630", "E3631", "E3632", "E3633", "E3634", "E3635", "E3636", "E3637", "E3638"));
    }
}
