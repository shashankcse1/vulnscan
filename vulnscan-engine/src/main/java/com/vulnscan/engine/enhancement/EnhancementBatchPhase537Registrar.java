package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 537 (E5718–E5728). */
@Component
public class EnhancementBatchPhase537Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase537Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(537, 5718, 5728, 1094,
                List.of("E5718", "E5719", "E5720", "E5721", "E5722", "E5723", "E5724", "E5725", "E5726", "E5727", "E5728"));
    }
}
