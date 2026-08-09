package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 648 (E6939–E6949). */
@Component
public class EnhancementBatchPhase648Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase648Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(648, 6939, 6949, 1205,
                List.of("E6939", "E6940", "E6941", "E6942", "E6943", "E6944", "E6945", "E6946", "E6947", "E6948", "E6949"));
    }
}
