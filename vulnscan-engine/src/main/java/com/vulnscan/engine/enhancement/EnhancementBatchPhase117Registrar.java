package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 117 (E1133–E1143). */
@Component
public class EnhancementBatchPhase117Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase117Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(117, 1133, 1143, 648,
                List.of("E1133", "E1134", "E1135", "E1136", "E1137", "E1138", "E1139", "E1140", "E1141", "E1142", "E1143"));
    }
}
