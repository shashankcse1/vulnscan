package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 596 (E6367–E6377). */
@Component
public class EnhancementBatchPhase596Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase596Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(596, 6367, 6377, 1153,
                List.of("E6367", "E6368", "E6369", "E6370", "E6371", "E6372", "E6373", "E6374", "E6375", "E6376", "E6377"));
    }
}
