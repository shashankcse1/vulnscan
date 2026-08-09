package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 162 (E1628–E1638). */
@Component
public class EnhancementBatchPhase162Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase162Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(162, 1628, 1638, 693,
                List.of("E1628", "E1629", "E1630", "E1631", "E1632", "E1633", "E1634", "E1635", "E1636", "E1637", "E1638"));
    }
}
