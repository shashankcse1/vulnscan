package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 120 (E1166–E1176). */
@Component
public class EnhancementBatchPhase120Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase120Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(120, 1166, 1176, 651,
                List.of("E1166", "E1167", "E1168", "E1169", "E1170", "E1171", "E1172", "E1173", "E1174", "E1175", "E1176"));
    }
}
