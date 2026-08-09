package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 132 (E1298–E1308). */
@Component
public class EnhancementBatchPhase132Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase132Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(132, 1298, 1308, 663,
                List.of("E1298", "E1299", "E1300", "E1301", "E1302", "E1303", "E1304", "E1305", "E1306", "E1307", "E1308"));
    }
}
