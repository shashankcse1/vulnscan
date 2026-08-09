package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 704 (E7555–E7565). */
@Component
public class EnhancementBatchPhase704Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase704Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(704, 7555, 7565, 1261,
                List.of("E7555", "E7556", "E7557", "E7558", "E7559", "E7560", "E7561", "E7562", "E7563", "E7564", "E7565"));
    }
}
