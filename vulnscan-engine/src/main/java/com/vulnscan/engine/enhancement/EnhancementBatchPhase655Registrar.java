package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 655 (E7016–E7026). */
@Component
public class EnhancementBatchPhase655Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase655Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(655, 7016, 7026, 1212,
                List.of("E7016", "E7017", "E7018", "E7019", "E7020", "E7021", "E7022", "E7023", "E7024", "E7025", "E7026"));
    }
}
