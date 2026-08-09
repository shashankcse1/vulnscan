package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 401 (E4222–E4232). */
@Component
public class EnhancementBatchPhase401Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase401Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(401, 4222, 4232, 958,
                List.of("E4222", "E4223", "E4224", "E4225", "E4226", "E4227", "E4228", "E4229", "E4230", "E4231", "E4232"));
    }
}
