package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 711 (E7632–E7642). */
@Component
public class EnhancementBatchPhase711Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase711Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(711, 7632, 7642, 1268,
                List.of("E7632", "E7633", "E7634", "E7635", "E7636", "E7637", "E7638", "E7639", "E7640", "E7641", "E7642"));
    }
}
