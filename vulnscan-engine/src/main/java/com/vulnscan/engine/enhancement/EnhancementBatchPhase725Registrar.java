package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 725 (E7786–E7796). */
@Component
public class EnhancementBatchPhase725Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase725Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(725, 7786, 7796, 1282,
                List.of("E7786", "E7787", "E7788", "E7789", "E7790", "E7791", "E7792", "E7793", "E7794", "E7795", "E7796"));
    }
}
