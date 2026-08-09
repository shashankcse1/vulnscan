package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 79 (E0731–E0741). */
@Component
public class EnhancementBatchPhase79Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase79Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(79, 731, 741, 597,
                List.of("E0731", "E0732", "E0733", "E0734", "E0735", "E0736", "E0737", "E0738", "E0739", "E0740", "E0741"));
    }
}
