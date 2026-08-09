package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 382 (E4013–E4023). */
@Component
public class EnhancementBatchPhase382Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase382Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(382, 4013, 4023, 939,
                List.of("E4013", "E4014", "E4015", "E4016", "E4017", "E4018", "E4019", "E4020", "E4021", "E4022", "E4023"));
    }
}
