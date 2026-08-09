package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 410 (E4321–E4331). */
@Component
public class EnhancementBatchPhase410Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase410Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(410, 4321, 4331, 967,
                List.of("E4321", "E4322", "E4323", "E4324", "E4325", "E4326", "E4327", "E4328", "E4329", "E4330", "E4331"));
    }
}
