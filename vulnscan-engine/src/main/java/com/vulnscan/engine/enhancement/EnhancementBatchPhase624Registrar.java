package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 624 (E6675–E6685). */
@Component
public class EnhancementBatchPhase624Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase624Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(624, 6675, 6685, 1181,
                List.of("E6675", "E6676", "E6677", "E6678", "E6679", "E6680", "E6681", "E6682", "E6683", "E6684", "E6685"));
    }
}
