package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 121 (E1177–E1187). */
@Component
public class EnhancementBatchPhase121Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase121Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(121, 1177, 1187, 652,
                List.of("E1177", "E1178", "E1179", "E1180", "E1181", "E1182", "E1183", "E1184", "E1185", "E1186", "E1187"));
    }
}
