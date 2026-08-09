package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 446 (E4717–E4727). */
@Component
public class EnhancementBatchPhase446Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase446Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(446, 4717, 4727, 1003,
                List.of("E4717", "E4718", "E4719", "E4720", "E4721", "E4722", "E4723", "E4724", "E4725", "E4726", "E4727"));
    }
}
