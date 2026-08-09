package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 535 (E5696–E5706). */
@Component
public class EnhancementBatchPhase535Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase535Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(535, 5696, 5706, 1092,
                List.of("E5696", "E5697", "E5698", "E5699", "E5700", "E5701", "E5702", "E5703", "E5704", "E5705", "E5706"));
    }
}
