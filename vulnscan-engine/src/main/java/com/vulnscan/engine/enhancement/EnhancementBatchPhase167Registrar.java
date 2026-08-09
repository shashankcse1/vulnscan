package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 167 (E1683–E1693). */
@Component
public class EnhancementBatchPhase167Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase167Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(167, 1683, 1693, 698,
                List.of("E1683", "E1684", "E1685", "E1686", "E1687", "E1688", "E1689", "E1690", "E1691", "E1692", "E1693"));
    }
}
