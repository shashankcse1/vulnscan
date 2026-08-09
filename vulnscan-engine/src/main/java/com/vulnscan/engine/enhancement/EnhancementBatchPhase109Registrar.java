package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 109 (E1045–E1055). */
@Component
public class EnhancementBatchPhase109Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase109Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(109, 1045, 1055, 640,
                List.of("E1045", "E1046", "E1047", "E1048", "E1049", "E1050", "E1051", "E1052", "E1053", "E1054", "E1055"));
    }
}
