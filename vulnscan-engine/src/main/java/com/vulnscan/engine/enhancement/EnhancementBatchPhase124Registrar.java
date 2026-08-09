package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 124 (E1210–E1220). */
@Component
public class EnhancementBatchPhase124Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase124Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(124, 1210, 1220, 655,
                List.of("E1210", "E1211", "E1212", "E1213", "E1214", "E1215", "E1216", "E1217", "E1218", "E1219", "E1220"));
    }
}
