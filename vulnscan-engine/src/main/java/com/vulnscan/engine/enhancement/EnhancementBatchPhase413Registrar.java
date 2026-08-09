package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 413 (E4354–E4364). */
@Component
public class EnhancementBatchPhase413Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase413Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(413, 4354, 4364, 970,
                List.of("E4354", "E4355", "E4356", "E4357", "E4358", "E4359", "E4360", "E4361", "E4362", "E4363", "E4364"));
    }
}
