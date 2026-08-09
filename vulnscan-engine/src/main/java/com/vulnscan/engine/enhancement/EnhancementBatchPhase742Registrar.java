package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 742 (E7973–E7983). */
@Component
public class EnhancementBatchPhase742Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase742Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(742, 7973, 7983, 1299,
                List.of("E7973", "E7974", "E7975", "E7976", "E7977", "E7978", "E7979", "E7980", "E7981", "E7982", "E7983"));
    }
}
