package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 679 (E7280–E7290). */
@Component
public class EnhancementBatchPhase679Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase679Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(679, 7280, 7290, 1236,
                List.of("E7280", "E7281", "E7282", "E7283", "E7284", "E7285", "E7286", "E7287", "E7288", "E7289", "E7290"));
    }
}
