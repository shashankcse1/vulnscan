package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 673 (E7214–E7224). */
@Component
public class EnhancementBatchPhase673Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase673Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(673, 7214, 7224, 1230,
                List.of("E7214", "E7215", "E7216", "E7217", "E7218", "E7219", "E7220", "E7221", "E7222", "E7223", "E7224"));
    }
}
