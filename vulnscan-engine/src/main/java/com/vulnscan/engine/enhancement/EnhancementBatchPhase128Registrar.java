package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 128 (E1254–E1264). */
@Component
public class EnhancementBatchPhase128Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase128Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(128, 1254, 1264, 659,
                List.of("E1254", "E1255", "E1256", "E1257", "E1258", "E1259", "E1260", "E1261", "E1262", "E1263", "E1264"));
    }
}
