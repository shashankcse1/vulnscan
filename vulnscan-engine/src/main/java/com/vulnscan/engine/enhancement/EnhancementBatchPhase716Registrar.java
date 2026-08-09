package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 716 (E7687–E7697). */
@Component
public class EnhancementBatchPhase716Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase716Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(716, 7687, 7697, 1273,
                List.of("E7687", "E7688", "E7689", "E7690", "E7691", "E7692", "E7693", "E7694", "E7695", "E7696", "E7697"));
    }
}
