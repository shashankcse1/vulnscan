package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 175 (E1771–E1781). */
@Component
public class EnhancementBatchPhase175Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase175Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(175, 1771, 1781, 706,
                List.of("E1771", "E1772", "E1773", "E1774", "E1775", "E1776", "E1777", "E1778", "E1779", "E1780", "E1781"));
    }
}
