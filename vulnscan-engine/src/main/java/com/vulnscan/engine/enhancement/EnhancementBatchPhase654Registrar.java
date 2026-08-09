package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 654 (E7005–E7015). */
@Component
public class EnhancementBatchPhase654Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase654Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(654, 7005, 7015, 1211,
                List.of("E7005", "E7006", "E7007", "E7008", "E7009", "E7010", "E7011", "E7012", "E7013", "E7014", "E7015"));
    }
}
